"""Reopen the existing LUKS file. Never create, format or replace storage."""
import argparse
import base64
import json
from pathlib import Path
import subprocess

from environment_lifecycle import Refused, RUN
from import_target_images import VM, guest, identity

ROOT = "/var/lib/sova-qualification/user-journey-b0be270e62"
PROGRAM = r'''
import json,os,pathlib,subprocess,sys
root=pathlib.Path('/var/lib/sova-qualification/user-journey-b0be270e62')
image=root/'data.luks';mount=root/'mounted';mapper='/dev/mapper/sova-b0be270e62'
if os.geteuid()!=0 or pathlib.Path('/etc/machine-id').read_text().strip()!='a789f623bca040989f282881d9a21654':raise ValueError('Wrong VM')
if image.is_symlink() or not image.is_file() or image.stat().st_uid!=0:raise ValueError('Original backing file required')
def call(args,**kwargs):
 p=subprocess.run(args,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=30,**kwargs)
 if p.returncode:raise RuntimeError('Existing volume operation refused')
 return p.stdout
metadata=json.loads((root/'volume.json').read_text())
if metadata['run_id']!='b0be270e62' or metadata['luks_uuid']!=call(['cryptsetup','luksUUID',str(image)]).decode().strip():raise ValueError('LUKS identity differs')
key=sys.stdin.buffer.read(65)
if len(key)!=64:raise ValueError('Exactly 64 key bytes required')
if not pathlib.Path(mapper).exists():
 if list(mount.iterdir()):raise ValueError('Unencrypted mountpoint is not empty')
 call(['cryptsetup','open','--type','luks','--key-file','-',str(image),'sova-b0be270e62'],input=key)
status=call(['cryptsetup','status','sova-b0be270e62']).decode()
device=next((x.split(':',1)[1].strip() for x in status.splitlines() if x.strip().startswith('device:')),None)
loops=json.loads(call(['losetup','--list','--json','--output','NAME,BACK-FILE']))
if not any(x.get('name')==device and pathlib.Path(x.get('back-file','')).resolve()==image for x in loops['loopdevices']):raise ValueError('Mapper does not belong to retained file')
found=json.loads(call(['findmnt','-J','-T',str(mount)]))['filesystems'][0]
if found['target']!=str(mount):
 if list(mount.iterdir()):raise ValueError('Never mount over existing files')
 call(['mount','-o','nodev,nosuid,noexec',mapper,str(mount)])
found=json.loads(call(['findmnt','-J','-T',str(mount)]))['filesystems'][0]
if found['source']!=mapper or found['target']!=str(mount) or (mount/'.sova-encrypted-volume').read_text().strip()!='b0be270e62':raise ValueError('Existing mounted identity differs')
print(json.dumps({'existing_volume_verified':True,'formatted':False,'key_file_written':False}))
'''


def decode_key(raw):
    text = raw.strip().decode("ascii")
    candidates = set()
    for decode in (bytes.fromhex, lambda value: base64.b64decode(value, validate=True)):
        try:
            value = decode(text)
            if len(value) == 64:
                candidates.add(value)
        except ValueError:
            pass
    if len(candidates) != 1:
        raise Refused("Unsupported retained key encoding; never regenerate the key")
    return candidates.pop()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inputs", type=Path, required=True)
    parser.add_argument("--verify-key-only", action="store_true", help="Verify the retained passphrase without changing the mapper or mount")
    args = parser.parse_args()
    identity()
    reference = json.loads((args.inputs / "target-volume-key-reference.json").read_text())
    if (reference.get("service"), reference.get("account"), reference.get("key_bytes")) != (
        "sova.personal.qualification." + RUN, "target-volume", 64
    ):
        raise Refused("Only the existing personal Keychain reference is supported")
    # No key is required for an already verified active mount.
    mount = ROOT + "/mounted"
    current = json.loads(guest("findmnt", "-J", "-T", mount))["filesystems"][0]
    if current["target"] == mount and not args.verify_key_only:
        marker = guest("cat", mount + "/.sova-encrypted-volume").decode().strip()
        if current["source"] != "/dev/mapper/sova-" + RUN or marker != RUN:
            raise Refused("Unexpected active volume")
        # The same retained-file/UUID/loop/mount checks still apply. The
        # already-open branch never consumes this placeholder as a key.
        result = subprocess.run(["limactl", "shell", "--workdir=/", VM, "--", "sudo", "-n", "python3", "-c", PROGRAM],
                                input=bytes(64), capture_output=True, timeout=100)
        if result.returncode:
            raise Refused("Active mapper is not the original retained volume")
        print(json.dumps({"existing_volume_verified": True, "keychain_read": False, "formatted": False}))
        return
    try:
        secret = subprocess.run(["/usr/bin/security", "find-generic-password", "-s", reference["service"],
                                 "-a", reference["account"], "-w"], capture_output=True,
                                timeout=60 if args.verify_key_only else 20)
    except subprocess.TimeoutExpired:
        raise Refused("Keychain access was not confirmed; user approval may be required") from None
    if secret.returncode:
        raise Refused("Existing Keychain key unavailable; user unlock may be required")
    key = decode_key(secret.stdout)
    if args.verify_key_only:
        # The identity/mount checks above and the existing LUKS UUID are
        # verified separately. --test-passphrase never opens a new mapping.
        result = subprocess.run(["limactl", "shell", "--workdir=/", VM, "--", "sudo", "-n", "cryptsetup",
                                 "open", "--test-passphrase", "--type", "luks", "--key-file", "-", ROOT + "/data.luks"],
                                input=key, capture_output=True, timeout=30)
        if result.returncode:
            raise Refused("Retained Keychain key does not unlock the original LUKS file")
        print(json.dumps({"retained_key_verified": True, "mapper_or_mount_changed": False, "key_exported_to_file": False}))
        return
    result = subprocess.run(["limactl", "shell", "--workdir=/", VM, "--", "sudo", "-n", "python3", "-c", PROGRAM],
                            input=key, capture_output=True, timeout=100)
    if result.returncode:
        raise Refused("Existing encrypted volume could not be reopened; no format attempted")
    print(result.stdout.decode().strip())


if __name__ == "__main__":
    main()

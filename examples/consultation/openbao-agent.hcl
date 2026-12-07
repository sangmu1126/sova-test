# Operator deployment values. Keep the client key in the Agent-only mount.
exit_after_auth = false

vault {
  address = "https://openbao.internal:8200"
  ca_cert = "/etc/consultation/agent/server-ca.pem"
}

auto_auth {
  method "cert" {
    mount_path = "auth/consultation-workload"

    config = {
      name        = "consultation-transit"
      ca_cert     = "/etc/consultation/agent/server-ca.pem"
      client_cert = "/etc/consultation/agent/workload.pem"
      client_key  = "/etc/consultation/agent/workload.key"
      reload      = true
    }
  }

  sink "file" {
    config = {
      path = "/run/consultation-transit/token"
      mode = 384 # 0600
    }
  }
}

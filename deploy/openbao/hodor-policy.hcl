# Hodor's policy in OpenBao: make signing keys, import one made elsewhere, read their public keys and sign
# with them, on Hodor's own Transit mount, and nothing else. Nothing here reads, exports or backs up a key,
# changes a key's settings, rotates or deletes a key, encrypts or decrypts, or reaches any other path.
#
# The mount is `hodor-transit`. An installation that mounts Transit elsewhere replaces `hodor-transit` below
# with its mount, the value of HODOR_OPENBAO_TRANSIT_MOUNT. See docs/operations/keys-in-openbao.md.

# Make a key, and read what OpenBao says of it: its type, its settings and its public key. A key is made with
# its type alone, so it is never exportable and has no plaintext backup. `+` is one segment of the path, so
# `keys/<name>/config`, `keys/<name>/rotate` and the other paths under a key are not reached.
path "hodor-transit/keys/+" {
  capabilities = ["update", "read"]
  allowed_parameters = {
    "type" = ["ecdsa-p256", "rsa-2048", "ed25519"]
  }
}

# Read OpenBao's wrapping key, the public key a key to import is wrapped under.
path "hodor-transit/wrapping_key" {
  capabilities = ["read"]
}

# Import a key made elsewhere, such as Apple's for Sign in with Apple: a key on P-256, wrapped under the
# wrapping key, with its type and hash function and no other parameter, so it is never exportable and has no
# plaintext backup.
path "hodor-transit/keys/+/import" {
  capabilities = ["update"]
  allowed_parameters = {
    "ciphertext"    = []
    "type"          = ["ecdsa-p256"]
    "hash_function" = ["SHA256"]
  }
}

# Sign with a key.
path "hodor-transit/sign/+" {
  capabilities = ["update"]
}

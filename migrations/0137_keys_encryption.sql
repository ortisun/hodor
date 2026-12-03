-- A tenant's encryption keys (Issue-152): `RSA-OAEP-256`, an RSA key of at
-- least 3072 bits, and `ECDH-ES`, a key on P-256, in the encryption key set,
-- made by the local provider. Each carries its public key in the columns of
-- its kind, as a signing key of that kind does.
-- See docs/architecture/contexts/keys.md, "Encryption keys" and "Storage".

ALTER TABLE keys.key_version DROP CONSTRAINT key_version_algorithm_fits_use;
ALTER TABLE keys.key_version ADD CONSTRAINT key_version_algorithm_fits_use CHECK (
    (key_use = 'sig' AND algorithm IN ('ES256', 'RS256', 'PS256', 'EdDSA'))
    OR (key_use = 'enc' AND algorithm IN ('RSA-OAEP-256', 'ECDH-ES'))
    OR (key_use = 'data' AND algorithm = 'A256GCM')
);

ALTER TABLE keys.key_version DROP CONSTRAINT key_version_public_key_fits_algorithm;
ALTER TABLE keys.key_version ADD CONSTRAINT key_version_public_key_fits_algorithm CHECK (
    CASE algorithm
        WHEN 'ES256' THEN coalesce(octet_length(public_p256_x), 0) = 32
            AND coalesce(octet_length(public_p256_y), 0) = 32
            AND public_rsa_modulus IS NULL AND public_rsa_exponent IS NULL
            AND public_ed25519 IS NULL
        WHEN 'ECDH-ES' THEN coalesce(octet_length(public_p256_x), 0) = 32
            AND coalesce(octet_length(public_p256_y), 0) = 32
            AND public_rsa_modulus IS NULL AND public_rsa_exponent IS NULL
            AND public_ed25519 IS NULL
        WHEN 'EdDSA' THEN coalesce(octet_length(public_ed25519), 0) = 32
            AND public_p256_x IS NULL AND public_p256_y IS NULL
            AND public_rsa_modulus IS NULL AND public_rsa_exponent IS NULL
        WHEN 'A256GCM' THEN public_p256_x IS NULL AND public_p256_y IS NULL
            AND public_rsa_modulus IS NULL AND public_rsa_exponent IS NULL
            AND public_ed25519 IS NULL
        WHEN 'RSA-OAEP-256' THEN coalesce(octet_length(public_rsa_modulus), 0) >= 384
            AND coalesce(octet_length(public_rsa_exponent), 0) > 0
            AND public_p256_x IS NULL AND public_p256_y IS NULL
            AND public_ed25519 IS NULL
        ELSE coalesce(octet_length(public_rsa_modulus), 0) >= 256
            AND coalesce(octet_length(public_rsa_exponent), 0) > 0
            AND public_p256_x IS NULL AND public_p256_y IS NULL
            AND public_ed25519 IS NULL
    END
);

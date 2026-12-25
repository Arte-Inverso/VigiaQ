# Claves gestionadas (demostración)
resource "aws_kms_key" "datos_legado" {
  description = "Clave de cifrado de datos legados"
  key_spec    = "RSA_3072"
  is_enabled  = true
}

resource "aws_kms_key" "datos_nuevos" {
  description = "Clave de cifrado de datos nuevos"
  key_spec    = "ECC_NIST_P256"
}

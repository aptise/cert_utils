openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-521 -out ec-256.pem
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-521 -out ec-384.pem
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-521 -out ec-521.pem
openssl genpkey -algorithm RSA -out rsa-3072.pem -pkeyopt rsa_keygen_bits:2048
openssl genpkey -algorithm RSA -out rsa-3072.pem -pkeyopt rsa_keygen_bits:3072
openssl genpkey -algorithm RSA -out rsa-3072.pem -pkeyopt rsa_keygen_bits:4096

# OpenSSL creates serialized keys by default
openssl genpkey -algorithm ML-DSA-44 -out ml-dsa-44--serialized.pem

# pythons cryptography does not like them
# create seed-only keys instead
openssl genpkey -algorithm ML-DSA-44 -provparam ml-dsa.output_formats=seed-only -out ml-dsa-44.pem

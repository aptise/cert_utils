openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-521 -out ec-256.pem
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-521 -out ec-384.pem
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-521 -out ec-521.pem
openssl genpkey -algorithm RSA -out rsa-3072.pem -pkeyopt rsa_keygen_bits:2048
openssl genpkey -algorithm RSA -out rsa-3072.pem -pkeyopt rsa_keygen_bits:3072
openssl genpkey -algorithm RSA -out rsa-3072.pem -pkeyopt rsa_keygen_bits:4096


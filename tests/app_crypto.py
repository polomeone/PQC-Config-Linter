from cryptography.hazmat.primitives.asymmetric import ec, rsa

# Генерация ключа в приложении
private_key = ec.generate_private_key(ec.SECP256R1())
rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

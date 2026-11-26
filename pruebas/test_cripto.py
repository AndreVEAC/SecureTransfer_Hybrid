from cripto import *

priv, pub = generar_par_llaves_rsa()
pwd = generar_password_camellia()
msg = b"Hola mundo"

cifrado = cifrar_camellia(msg, pwd)
pwd_cif = cifrar_password_rsa(pwd, pub)

assert descifrar_camellia(cifrado, descifrar_password_rsa(pwd_cif, priv)) == msg
print("SHA-384:", calcular_sha384(msg)[:32], "...")
print("SHA-512:", calcular_sha512(cifrado)[:32], "...")
print("BLAKE2 :", calcular_blake2(pwd_cif)[:32], "...")
print("Todo OK")
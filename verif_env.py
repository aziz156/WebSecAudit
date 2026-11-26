"""Vérifie que l'environnement est prêt : Python, bibliothèques, HTTP et TLS."""
import sys
import ssl
import socket

import certifi
import cryptography
import requests

# 1) Les versions installées
print("Python       :", sys.version.split()[0])
print("OpenSSL      :", ssl.OPENSSL_VERSION)
print("requests     :", requests.__version__)
print("cryptography :", cryptography.__version__)

# 2) Une requête HTTP normale, comme un navigateur
reponse = requests.get("https://example.com", timeout=10)
print("\nHTTP", reponse.status_code, "-", len(reponse.headers), "en-têtes reçus")
for nom, valeur in reponse.headers.items():
    print("   ", nom, ":", valeur)

# 3) Un handshake TLS fait à la main avec socket + ssl
#    certifi : même liste d'autorités de confiance que requests (celle de Mozilla)
contexte = ssl.create_default_context(cafile=certifi.where())
with socket.create_connection(("example.com", 443), timeout=10) as sock:
    with contexte.wrap_socket(sock, server_hostname="example.com") as tls:
        print("\nHandshake TLS réussi")
        print("   Version négociée :", tls.version())
        print("   Chiffrement      :", tls.cipher()[0])

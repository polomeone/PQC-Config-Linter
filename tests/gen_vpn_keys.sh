#!/bin/bash
# Генерация параметров Диффи-Хеллмана и сертификатов
openssl dhparam -out dh2048.pem 2048
openssl genrsa -out server.key 2048
openssl req -new -key server.key -out server.csr -sha1
openssl ecparam -name prime256v1 -genkey -out ec_key.pem

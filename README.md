# PQC & Legacy Crypto Config Linter

[English](#english) | [Русский](#русский)

---

## English

A lightweight static analyzer (CLI) to audit infrastructure configs, `Dockerfile`s, Ansible playbooks, shell scripts, and source code for **Post-Quantum Cryptography (PQC)** readiness and legacy primitives ahead of the **March 2027 ECDSA P-256 deprecation deadline**.

![CLI Demo (English)](img/preview-eng.jpg)

### What It Detects

* **`PQC-001` (HIGH):** Hardcoded `ECDSA P-256` curves (`prime256v1`, `secp256r1`, `nistp256`, `elliptic.P256`).
* **`PQC-002` (HIGH):** Short `RSA-1024` / `RSA-2048` key generation or `DH` parameters (`openssl`, Python `cryptography`, Go `crypto/rsa`, multi-line Ansible YAML).
* **`PQC-003` (CRITICAL):** Deprecated `SSLv2`, `SSLv3`, `TLSv1.0`, and `TLSv1.1` protocols (automatically ignores negation flags like `!SSLv2`).
* **`PQC-004` (MEDIUM):** `OpenSSH` `KexAlgorithms` missing hybrid post-quantum key exchange (`mlkem768x25519` / `sntrup761x25519`).
* **`PQC-005` (MEDIUM):** Container base images (`alpine < 3.20`, `ubuntu <= 22.04`, `debian <= bookworm`) in `Dockerfile` or `docker-compose.yml` shipping OpenSSL without native ML-KEM support.
* **`PQC-006` (LOW):** Weak hashes and ciphers (`MD5`, `SHA-1`, `RC4`, `3DES`).

### Usage

```bash
pip install rich

# Audit infrastructure configs, Dockerfiles, YAML, and scripts (default)
python3 crypto_lint.py /path/to/repo

# Switch output language to Russian
python3 crypto_lint.py /path/to/repo --lang ru

# Also scan application source code (.py, .go, .js, etc.)
python3 crypto_lint.py /path/to/repo --code

# Include documentation files (.md, .txt, .rst)
python3 crypto_lint.py /path/to/repo --include-docs

# Export JSON report & exit with code 1 on findings (for GitLab CI / GitHub Actions)
python3 crypto_lint.py . -o crypto_report.json --ci
```

Inline suppression is supported via `# crypto-lint: ignore` on any line.

---

## Русский

Лёгкий статический анализатор (CLI) для проверки инфраструктурных конфигов, `Dockerfile`, Ansible-плейбуков, скриптов и исходного кода на готовность к **постквантовой криптографии (PQC)** и наличие устаревающих примитивов к **дедлайну отказа от ECDSA P-256 в марте 2027 года**.

![Пример вывода CLI (Русский)](img/preview-ru.jpg)

### Что проверяет

* **`PQC-001` (HIGH):** Захардкоженные кривые `ECDSA P-256` (`prime256v1`, `secp256r1`, `nistp256`, `elliptic.P256`).
* **`PQC-002` (HIGH):** Генерация коротких ключей `RSA-1024` / `RSA-2048` или параметров `DH` (`openssl`, Python `cryptography`, Go `crypto/rsa`, многострочный Ansible YAML).
* **`PQC-003` (CRITICAL):** Устаревшие протоколы `SSLv2`, `SSLv3`, `TLSv1.0`, `TLSv1.1` (игнорирует флаги запрета вида `!SSLv2`).
* **`PQC-004` (MEDIUM):** Конфигурации `OpenSSH` (`KexAlgorithms`) без гибридного постквантового обмена ключами (`mlkem768x25519` / `sntrup761x25519`).
* **`PQC-005` (MEDIUM):** Базовые образы (`alpine < 3.20`, `ubuntu <= 22.04`, `debian <= bookworm`) в `Dockerfile` и `docker-compose.yml` со старым OpenSSL без нативного ML-KEM.
* **`PQC-006` (LOW):** Устаревшие алгоритмы хеширования и шифрования (`MD5`, `SHA-1`, `RC4`, `3DES`).

### Запуск

```bash
pip install rich

# Проверка инфраструктурных конфигов, Dockerfile, YAML и скриптов (по умолчанию)
python3 crypto_lint.py /path/to/repo

# Вывод рекомендаций на русском языке
python3 crypto_lint.py /path/to/repo --lang ru

# Включить проверку исходного кода приложений (.py, .go, .js и др.)
python3 crypto_lint.py /path/to/repo --code

# Включить проверку документации (.md, .txt, .rst)
python3 crypto_lint.py /path/to/repo --include-docs

# Выгрузка отчёта в JSON и выход с кодом 1 при наличии проблем (для GitLab CI / GitHub Actions)
python3 crypto_lint.py . -o crypto_report.json --ci
```

Для точечного игнорирования строки в конфиге поддерживается комментарий `# crypto-lint: ignore`.

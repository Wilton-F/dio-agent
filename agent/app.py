import hashlib
import hmac
import secrets
import sqlite3


_ITERACOES_PBKDF2 = 600_000
_TAMANHO_SALT = 16
_TAMANHO_HASH = hashlib.sha256().digest_size


def criar_hash_senha(senha):
    """Gera um hash PBKDF2 para armazenar, nunca a senha em texto puro."""
    if not isinstance(senha, str):
        raise TypeError("A senha deve ser uma string.")

    salt = secrets.token_bytes(_TAMANHO_SALT)
    digest = hashlib.pbkdf2_hmac(
        "sha256", senha.encode("utf-8"), salt, _ITERACOES_PBKDF2
    )
    return f"pbkdf2_sha256${_ITERACOES_PBKDF2}${salt.hex()}${digest.hex()}"


def _verificar_hash_senha(senha, hash_armazenado):
    if not isinstance(senha, str) or not isinstance(hash_armazenado, str):
        return False

    try:
        algoritmo, iteracoes, salt_hex, digest_hex = hash_armazenado.split("$")
        salt = bytes.fromhex(salt_hex)
        digest_esperado = bytes.fromhex(digest_hex)
        if (
            algoritmo != "pbkdf2_sha256"
            or int(iteracoes) != _ITERACOES_PBKDF2
            or len(salt) != _TAMANHO_SALT
            or len(digest_esperado) != _TAMANHO_HASH
        ):
            return False
    except (TypeError, ValueError):
        return False

    digest_calculado = hashlib.pbkdf2_hmac(
        "sha256", senha.encode("utf-8"), salt, _ITERACOES_PBKDF2
    )
    return hmac.compare_digest(digest_calculado, digest_esperado)


def fazer_login(usuario, senha, caminho_banco="banco_de_dados.db"):
    """Valida a senha contra um hash PBKDF2 salvo em usuarios.password_hash."""
    conexao = sqlite3.connect(caminho_banco)
    try:
        cursor = conexao.cursor()
        cursor.execute(
            "SELECT password_hash FROM usuarios WHERE username = ? LIMIT 1",
            (usuario,),
        )
        registro = cursor.fetchone()
    finally:
        conexao.close()

    autenticado = registro is not None and _verificar_hash_senha(
        senha, registro[0]
    )
    return "Acesso Concedido!" if autenticado else "Acesso Negado!"


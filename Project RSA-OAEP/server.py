from flask import Flask, render_template, request, jsonify
import logging
import os
from rsa_oaep import RSAOAEP

os.makedirs("logs", exist_ok=True)

logging.basicConfig(
    level=logging.DEBUG,
    format="%(asctime)s.%(msecs)03d | %(levelname)s | %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
    handlers=[
        logging.FileHandler("logs/server.log", encoding="utf-8"),
        logging.StreamHandler()
    ]
)

server_logger = logging.getLogger("SERVER")

app = Flask(__name__)

# Clave RSA 1024 bits
rsa = RSAOAEP(key_size=1024)

VALID_USERNAME = "admin"
VALID_PASSWORD = "password123"


@app.route("/")
def index():
    server_logger.info("GET /")
    return render_template("index.html")


@app.route("/api/public-key", methods=["GET"])
def get_public_key():
    n, e = rsa.public_key
    server_logger.info("GET /api/public-key")
    return jsonify({
        "success": True,
        "n": n,
        "e": e,
        "key_size": 1024
    })


@app.route("/api/login", methods=["POST"])
def login():
    data = request.get_json(force=True)
    encryption_type = data.get("encryption_type", "no_encryption")

    server_logger.info("POST /api/login")
    server_logger.info(f"encryption_type={encryption_type}")
    server_logger.info(f"raw_request={data}")

    try:
        if encryption_type == "no_encryption":
            username = data.get("username", "")
            password = data.get("password", "")

            server_logger.warning(f"texto_plano username={username}")
            server_logger.warning(f"texto_plano password={password}")

        elif encryption_type == "rsa_encryption":
            username = data.get("username", "")
            password = data.get("password", "")
            n, e= rsa.public_key
            n, d= rsa.private_key
            from rsa_oaep import rsa_encrypt
            from rsa_oaep import rsa_decrypt
            #encriptar RSA
            server_logger.info("RSA crypt en backend:  username/password")
            username_bytes_full = rsa_encrypt(username.encode("utf-8"), n, e)
            password_bytes_full = rsa_encrypt(password.encode("utf-8"), n, e)
            server_logger.info(f"rsa_username_cripted={username_bytes_full}")
            server_logger.info(f"rsa_password_cripted={password_bytes_full}")
            #desencriptar RSA
            server_logger.info("RSA decrypt en backend:  username/password")
            username_bytes = rsa_decrypt(username_bytes_full, n, d)
            password_bytes = rsa_decrypt(password_bytes_full, n, d)
            username = username_bytes.lstrip(b"\x00").decode("utf-8", errors="replace")
            password = password_bytes.lstrip(b"\x00").decode("utf-8", errors="replace")  
            server_logger.info(f"decrypted_username={username}")
            server_logger.info(f"decrypted_password={password}")


        elif encryption_type == "rsa_oaep_encryption":
            username = data.get("username", "")
            password = data.get("password", "")
            #encriptar RSA-OAEP
            server_logger.info("RSA-OAEP crypt backend:  username/password")
            username_ct = rsa.encrypt_oaep(username.encode("utf-8"))
            password_ct = rsa.encrypt_oaep(password.encode("utf-8"))
            server_logger.info(f"username_ct_hex={username_ct.hex()}")
            server_logger.info(f"password_ct_hex={password_ct.hex()}")
            #desencriptar RSA-OAEP
            server_logger.info("RSA-OAEP decrypt backend:  username/password")
            username = rsa.decrypt_oaep(username_ct).decode("utf-8", errors="replace").rstrip("\x00")
            password = rsa.decrypt_oaep(password_ct).decode("utf-8", errors="replace").rstrip("\x00")
            server_logger.info(f"decrypted_username={username}")
            server_logger.info(f"decrypted_password={password}")
            

        else:
            return jsonify({
                "success": False,
                "message": "Bad"
            }), 400

        ok = (username == VALID_USERNAME and password == VALID_PASSWORD)
        server_logger.info(f"auth_result={ok}")

        if ok:
            return jsonify({
                "success": True,
                "message": "Login Match",
                "encryption": encryption_type,
                "username": username
            })

        return jsonify({
            "success": False,
            "message": "No Match",
            "encryption": encryption_type
        })

    except Exception as e:
        server_logger.exception("login_error")
        return jsonify({
            "success": False,
            "message": f"Error: {str(e)}",
            "encryption": encryption_type
        }), 500


if __name__ == "__main__":
    print("=" * 80)
    print("🚀 TEST LOGIN:Textplain - RSA-textplain, RSA-OAEP (1024 bits)")
    #print("=" * 80)
    print("📡 http://localhost:5000")
    print("📝 Logs: logs/rsa_oaep_crypto.log, logs/server.log")
    #print("🔍 Wireshark: tcp.port == 5000")
    #print("=" * 80)
    app.run(debug=True, port=5000)
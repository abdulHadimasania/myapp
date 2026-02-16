from flask import Flask, request, jsonify
import json
from flask_bcrypt import Bcrypt
from flask_jwt_extended import (
    JWTManager,
    create_access_token,
    jwt_required,
    get_jwt,
    get_jwt_identity
)
from dotenv import load_dotenv
import os

# Load environment variables
load_dotenv()

app = Flask(__name__)

# Config JWT secret key from .env
app.config["JWT_SECRET_KEY"] = os.getenv("JWT_SECRET_KEY")
jwt = JWTManager(app)

bcrypt = Bcrypt(app)

USERS_FILE = "users.json"

# -------------------------
# Helper functions
# -------------------------
def load_users():
    try:
        with open(USERS_FILE, "r") as f:
            return json.load(f)
    except FileNotFoundError:
        return []

def save_users(users):
    with open(USERS_FILE, "w") as f:
        json.dump(users, f, indent=2)

def create_initial_admin():
    users = load_users()
    if not any(u['role'] == 'admin' for u in users):
        users.append({
            "id": 1,
            "username": "admin",
            "password": bcrypt.generate_password_hash("admin123").decode('utf-8'),
            "role": "admin"
        })
        save_users(users)

# -------------------------
# Routes
# -------------------------
@app.route("/register", methods=["POST"])
def register():
    data = request.get_json()  # Note: parentheses fixed
    users = load_users()
    
    if any(u['username'] == data['username'] for u in users):
        return jsonify({"msg": "username already exists"}), 400
    
    hashed_password = bcrypt.generate_password_hash(data['password']).decode('utf-8')
    users.append({
        'id': len(users) + 1,
        'username': data['username'],
        'password': hashed_password,
        'role': 'user'  # default role
    })
    save_users(users)
    
    return jsonify({'msg': 'user registered successfully'}), 201

@app.route("/login", methods=["POST"])
def login():
    data = request.get_json()
    users = load_users()
    user = next((u for u in users if u['username'] == data['username']), None)
    
    if not user or not bcrypt.check_password_hash(user['password'], data['password']):
        return jsonify({'msg': 'invalid credentials'}), 401
    
    # Use username as identity (string) and add role as additional_claims
    token = create_access_token(
        identity=user["username"],
        additional_claims={"role": user["role"]}
    )
    
    return {"access_token": token}

@app.route("/profile")
@jwt_required()
def profile():
    username = get_jwt_identity()  # string identity
    claims = get_jwt()  # dictionary containing role
    return {
        "message": "Profile access",
        "user": username,
        "role": claims["role"]
    }

@app.route("/admin")
@jwt_required()
def admin_only():
    claims = get_jwt()
    if claims["role"] != "admin":
        return {"error": "Forbidden"}, 403
    return {"message": f"Welcome admin {get_jwt_identity()}"}

# -------------------------
# Main
# -------------------------
if __name__ == "__main__":
    create_initial_admin()
    app.run(debug=True)

🔐 Secure RBAC API
A secure Role-Based Access Control (RBAC) API built with FastAPI, JWT authentication, and OAuth2.
This project demonstrates how real-world systems control who can access what using roles and permissions.

📌 Project Overview
This API provides:
Secure user authentication using JWT tokens
Role-based authorization (admin vs user)
Permission enforcement on protected endpoints
Centralized role and permission management

🛠️ Tech Stack
Python
FastAPI
OAuth2 Password Flow
JWT (JSON Web Tokens)
SQLAlchemy ORM
SQLite
Swagger UI (interactive API testing)

🧠 How RBAC Works in This API
Users authenticate with email + password
A JWT access token is issued
Each user has one or more roles
Roles contain permissions
Endpoints check permissions before allowing access

🔒 Security Highlights
Password hashing
Token-based authentication (no sessions)
Dependency-based authorization checks
Clear separation of authentication vs authorization
Admin-only protection enforced at API level

Project strcutre
app/
├── main.py          # API routes
├── database.py      # DB connection
├── models.py        # SQLAlchemy models
├── schemas.py       # Pydantic schemas
├── security.py      # Auth & JWT logic
├── deps.py          # Permission checks
├── seed.py          # Initial roles & permissions
auth.db              # SQLite database

# 🛡️ Sistema de Autenticación Híbrido (Sesiones + JWT)

![NodeJS](https://img.shields.io/badge/Node.js-43853D?style=for-the-badge&logo=node.js&logoColor=white)
![Express.js](https://img.shields.io/badge/Express.js-404D59?style=for-the-badge)
![SQLite](https://img.shields.io/badge/SQLite-07405E?style=for-the-badge&logo=sqlite&logoColor=white)
![JWT](https://img.shields.io/badge/JWT-black?style=for-the-badge&logo=JSON%20web%20tokens)
![JavaScript](https://img.shields.io/badge/JavaScript-F7DF1E?style=for-the-badge&logo=javascript&logoColor=black)

Este proyecto es una implementación robusta y segura de un sistema de autenticación en **Node.js**. Destaca por utilizar un enfoque **híbrido** que maneja tanto sesiones tradicionales (para navegación web) como JSON Web Tokens (JWT) con rotación de refresh tokens (para APIs stateless), todo bajo estrictas medidas de seguridad.

## 🚀 Características Principales

### 🔒 Seguridad Avanzada
* **Autenticación Híbrida:** Soporte simultáneo para `Express-Session` (cookies firmadas) y `JWT` (Access + Refresh Tokens).
* **Cifrado de Tokens:** Los Refresh Tokens se almacenan en la base de datos cifrados con **AES-256-GCM** (no se guardan en texto plano).
* **Protección CSRF:** Implementación de tokens anti-CSRF mediante `csurf` y cookies `SameSite: Strict`.
* **Rate Limiting:** Protección contra ataques de fuerza bruta en login y registro.
* **Secure Headers:** Uso de `Helmet` para configurar cabeceras HTTP seguras.
* **Bloqueo de Cuenta:** Bloqueo temporal tras múltiples intentos fallidos.

### 🛠️ Tecnologías Utilizadas

* **Backend:** Node.js + Express
* **Base de Datos:** SQLite3 (con `better-sqlite3`) optimizada en modo WAL.
* **Seguridad:** `bcrypt` (hashing), `crypto` (cifrado nativo), `helmet`, `csurf`.
* **Frontend:** HTML5 + Vanilla JS (Cliente ligero para demostración).

## 📡 Uso de la API

El proyecto incluye una interfaz web en `public/` para probar las funcionalidades visualmente, pero también expone los siguientes endpoints para su consumo:

| Método | Endpoint | Descripción |
| :--- | :--- | :--- |
| **POST** | `/auth/registrar` | Crea un nuevo usuario en el sistema. |
| **POST** | `/auth/iniciar-sesion` | Login. Acepta `{modo: 'sesion'}` o `{modo: 'jwt'}`. |
| **POST** | `/auth/refresh` | Renueva el Access Token usando el Refresh Token (Cookie httpOnly). |
| **POST** | `/auth/cerrar-sesion` | Destruye la sesión activa y revoca los tokens de refresco. |
| **GET** | `/auth/yo` | Devuelve la información del usuario autenticado actualmente. |
| **GET** | `/auth/admin/usuarios` | Lista todos los usuarios registrados (Requiere rol **ADMIN**). |
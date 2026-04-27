// Servidor Express con autenticación JWT
const express = require('express');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');

const app = express();
const PORT = 3000;

// Permite que el servidor entienda JSON
app.use(express.json());
app.use(express.static('public'));

// ===== DATOS SIMULADOS =====
const usuarios = [
    {
        id: 1,
        email: 'avalegria@espe.edu.ec',
        password: bcrypt.hashSync('AdonisA1010.', 10)// Contraseña hasheada para mayor seguridad
    }
];

const CLAVE_SECRETA = 'mi-clave-supersecreta-2024';
// En un entorno real, esta clave debería estar en una variable de entorno y no en el código fuente

// ===== RUTA 1: LOGIN =====
app.post('/login', (req, res) => {
    const { email, password } = req.body;

    // Buscar usuario
    const usuario = usuarios.find(u => u.email === email);
    if (!usuario) {
        return res.status(401).json({ mensaje: 'Email o contraseña incorrecta' });
    }

    // Verificar contraseña
    if (!bcrypt.compareSync(password, usuario.password)) {
        return res.status(401).json({ mensaje: 'Email o contraseña incorrecta' });
    }

    // Crear JWT
    const token = jwt.sign(
        { id: usuario.id, email: usuario.email, tipo: 'usuario' },
        CLAVE_SECRETA,
        { expiresIn: '1h' }
    );

    res.json({ mensaje: '¡Login exitoso!', token: token });
});

// ===== MIDDLEWARE: Verificar token =====
const verificarToken = (req, res, next) => {
    const token = req.headers['authorization'];

    if (!token) {
        return res.status(403).json({ mensaje: 'No enviaste token' });
    }

    const tokenLimpio = token.split(' ')[1];

    try {
        const datos = jwt.verify(tokenLimpio, CLAVE_SECRETA);
        req.usuario = datos;
        next();
    } catch (error) {
        res.status(401).json({ mensaje: 'Token inválido o expirado' });
    }
};

// ===== RUTA 2: Datos protegidos =====
app.get('/datos-secretos', verificarToken, (req, res) => {
    res.json({
        mensaje: '¡Bienvenido, ' + req.usuario.email + '!',
        datos: 'Esta información es privada',
        token_usuario: req.usuario
    });
});

// ===== RUTA 3: Perfil =====
app.get('/perfil', verificarToken, (req, res) => {
    res.json({
        id: req.usuario.id,
        email: req.usuario.email,
        mensaje: 'Este es tu perfil privado'
    });
});

// ===== RUTA 4: Logout =====
app.post('/logout', verificarToken, (req, res) => {
    res.json({ mensaje: '¡Has cerrado sesión!' });
});

// ===== INICIAR SERVIDOR =====
app.listen(PORT, () => {
    console.log('\n Servidor en http://localhost:3000');
    console.log(' Interfaz web en http://localhost:3000');
    console.log('\n Rutas:');
    console.log('  POST /login');
    console.log('  GET /datos-secretos (requiere token)');
    console.log('  GET /perfil (requiere token)');
    console.log('  POST /logout\n');
});
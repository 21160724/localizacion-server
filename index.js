import express from "express";
import cors from "cors";
import dotenv from "dotenv";
import session from "express-session";
import passport from "passport";
import { Strategy as GoogleStrategy } from "passport-google-oauth20";
import LocalStrategy from "passport-local";
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import pool from "./database/connection.js";

// Cargar variables de entorno (.env en local, en Railway vienen de Variables)
dotenv.config();

const app = express();

// ====== CORS ======
const allowedOrigins = [
  "http://localhost:5173",
  "http://localhost:3000",
  process.env.FRONTEND_URL, // ej: https://tu-front.vercel.app
].filter(Boolean);

app.use(
  cors({
    origin: allowedOrigins,
    credentials: true,
  })
);

app.use(express.json({ limit: "10mb" }));
app.use(express.urlencoded({ extended: true, limit: "10mb" }));

// ====== SESIONES (para passport) ======
app.use(
  session({
    secret: process.env.SESSION_SECRET || "dev_secret",
    resave: false,
    saveUninitialized: false,
    cookie: {
      secure: false, // si luego usas HTTPS directo y trust proxy, puedes poner true
      maxAge: 24 * 60 * 60 * 1000,
    },
  })
);

// ====== PASSPORT ======
app.use(passport.initialize());
app.use(passport.session());

// ========== HELPERS MYSQL ==========
const findUserByEmail = async (email) => {
  const [rows] = await pool.execute(
    "SELECT * FROM usuarios WHERE email = ?",
    [email]
  );
  return rows[0];
};

const findUserByGoogleId = async (googleId) => {
  const [rows] = await pool.execute(
    "SELECT * FROM usuarios WHERE google_id = ?",
    [googleId]
  );
  return rows[0];
};

const createUser = async (userData) => {
  const { name, email, password, googleId, foto } = userData;
  const [result] = await pool.execute(
    `INSERT INTO usuarios (nombre, email, password, google_id, foto, creado_en, actualizado_en) 
     VALUES (?, ?, ?, ?, ?, NOW(), NOW())`,
    [name, email, password, googleId, foto]
  );
  return result.insertId;
};

const updateUserGoogleId = async (userId, googleId) => {
  await pool.execute(
    "UPDATE usuarios SET google_id = ?, actualizado_en = NOW() WHERE id = ?",
    [googleId, userId]
  );
};

// ========== ESTRATEGIA LOCAL ==========
passport.use(
  new LocalStrategy(
    { usernameField: "email" },
    async (email, password, done) => {
      try {
        const user = await findUserByEmail(email);
        if (!user) {
          return done(null, false, { message: "Usuario no encontrado" });
        }

        if (!user.password) {
          return done(null, false, {
            message: "Este usuario usa autenticación Google",
          });
        }

        const isMatch = await bcrypt.compare(password, user.password);
        if (!isMatch) {
          return done(null, false, { message: "Contraseña incorrecta" });
        }

        return done(null, user);
      } catch (error) {
        return done(error);
      }
    }
  )
);

// ========== ESTRATEGIA GOOGLE OAUTH ==========
const GOOGLE_CALLBACK_URL =
  process.env.GOOGLE_CALLBACK_URL || "http://localhost:5000/auth/google/callback";

passport.use(
  new GoogleStrategy(
    {
      clientID: process.env.GOOGLE_CLIENT_ID || "",
      clientSecret: process.env.GOOGLE_CLIENT_SECRET || "",
      callbackURL: GOOGLE_CALLBACK_URL,
    },
    async (accessToken, refreshToken, profile, done) => {
      try {
        let user = await findUserByGoogleId(profile.id);

        if (!user) {
          user = await findUserByEmail(profile.emails[0].value);

          if (user) {
            await updateUserGoogleId(user.id, profile.id);
          } else {
            const userId = await createUser({
              name: profile.displayName,
              email: profile.emails[0].value,
              password: null,
              googleId: profile.id,
              foto: profile.photos?.[0]?.value || null,
            });

            const [rows] = await pool.execute(
              "SELECT * FROM usuarios WHERE id = ?",
              [userId]
            );
            user = rows[0];
          }
        }

        return done(null, user);
      } catch (error) {
        return done(error, null);
      }
    }
  )
);

// ========== SERIALIZACIÓN ==========
passport.serializeUser((user, done) => {
  done(null, user.id);
});

passport.deserializeUser(async (id, done) => {
  try {
    const [rows] = await pool.execute(
      "SELECT id, nombre, email, foto, google_id FROM usuarios WHERE id = ?",
      [id]
    );
    done(null, rows[0]);
  } catch (error) {
    done(error, null);
  }
});

// ========== JWT ==========
const generateToken = (userId) => {
  return jwt.sign({ userId }, process.env.JWT_SECRET || "dev_jwt", {
    expiresIn: "7d",
  });
};

const authenticateToken = async (req, res, next) => {
  try {
    const token = req.headers.authorization?.split(" ")[1];

    if (!token) {
      return res.status(401).json({ error: "Token no proporcionado" });
    }

    const decoded = jwt.verify(token, process.env.JWT_SECRET || "dev_jwt");

    const [rows] = await pool.execute(
      "SELECT id, nombre, email, foto, google_id FROM usuarios WHERE id = ?",
      [decoded.userId]
    );

    if (!rows[0]) {
      return res.status(401).json({ error: "Usuario no encontrado" });
    }

    req.user = rows[0];
    next();
  } catch (error) {
    return res.status(401).json({ error: "Token inválido" });
  }
};

// ================= RUTAS =================

// Registro
app.post("/auth/register", async (req, res) => {
  try {
    const { name, email, password } = req.body;

    const passwordRegex =
      /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[@$!%*?&])[A-Za-z\d@$!%*?&]{8,}$/;
    if (!passwordRegex.test(password)) {
      return res.status(400).json({
        error:
          "La contraseña debe tener al menos 8 caracteres, una mayúscula, una minúscula, un número y un carácter especial",
      });
    }

    const existingUser = await findUserByEmail(email);
    if (existingUser) {
      return res.status(400).json({
        error: "El usuario ya existe",
      });
    }

    const saltRounds = 10;
    const hashedPassword = await bcrypt.hash(password, saltRounds);

    const userId = await createUser({
      name,
      email,
      password: hashedPassword,
      googleId: null,
      foto: null,
    });

    const token = generateToken(userId);

    res.status(201).json({
      message: "Usuario registrado exitosamente",
      token,
      user: {
        id: userId,
        name,
        email,
      },
    });
  } catch (error) {
    console.error("Error en registro:", error);
    res.status(500).json({ error: "Error del servidor" });
  }
});

// Login local
app.post("/auth/login", (req, res, next) => {
  passport.authenticate("local", (err, user, info) => {
    if (err) {
      return res.status(500).json({ error: "Error del servidor" });
    }
    if (!user) {
      return res.status(401).json({ error: info.message });
    }

    req.logIn(user, (err) => {
      if (err) {
        return res.status(500).json({ error: "Error al iniciar sesión" });
      }

      const token = generateToken(user.id);
      res.json({
        message: "Login exitoso",
        token,
        user: {
          id: user.id,
          name: user.nombre,
          email: user.email,
          foto: user.foto,
          google_id: user.google_id,
        },
      });
    });
  })(req, res, next);
});

// Google OAuth
app.get(
  "/auth/google",
  passport.authenticate("google", { scope: ["profile", "email"] })
);

app.get(
  "/auth/google/callback",
  passport.authenticate("google", {
    failureRedirect: `${
      process.env.FRONTEND_URL || "http://localhost:5173"
    }/login?error=google`,
  }),
  (req, res) => {
    const token = generateToken(req.user.id);
    const frontendBase = process.env.FRONTEND_URL || "http://localhost:5173";
    res.redirect(`${frontendBase}/auth-success?token=${token}`);
  }
);

// Usuario autenticado
app.get("/api/user", authenticateToken, (req, res) => {
  res.json({ user: req.user });
});

// Actualizar perfil
app.put("/api/user/profile", authenticateToken, async (req, res) => {
  try {
    const { nombre, foto } = req.body;

    let query = "UPDATE usuarios SET actualizado_en = NOW()";
    let params = [];

    if (nombre) {
      query += ", nombre = ?";
      params.push(nombre);
    }

    if (foto !== undefined) {
      query += ", foto = ?";
      params.push(foto);
    }

    query += " WHERE id = ?";
    params.push(req.user.id);

    await pool.execute(query, params);

    const [rows] = await pool.execute(
      "SELECT id, nombre, email, foto, google_id FROM usuarios WHERE id = ?",
      [req.user.id]
    );

    res.json({
      message: "Perfil actualizado correctamente",
      user: rows[0],
    });
  } catch (error) {
    console.error("Error actualizando perfil:", error);
    res.status(500).json({ error: "Error del servidor" });
  }
});

// Cambiar contraseña
app.put("/api/user/password", authenticateToken, async (req, res) => {
  try {
    const { currentPassword, newPassword } = req.body;

    if (req.user.google_id) {
      return res
        .status(400)
        .json({ error: "Usuarios de Google no pueden cambiar contraseña" });
    }

    const [userRows] = await pool.execute(
      "SELECT * FROM usuarios WHERE id = ?",
      [req.user.id]
    );

    const user = userRows[0];

    if (!user.password) {
      return res
        .status(400)
        .json({ error: "Este usuario no tiene contraseña configurada" });
    }

    const isMatch = await bcrypt.compare(currentPassword, user.password);
    if (!isMatch) {
      return res.status(400).json({ error: "Contraseña actual incorrecta" });
    }

    const passwordRegex =
      /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[@$!%*?&])[A-Za-z\d@$!%*?&]{8,}$/;
    if (!passwordRegex.test(newPassword)) {
      return res.status(400).json({
        error:
          "La contraseña debe tener al menos 8 caracteres, una mayúscula, una minúscula, un número y un carácter especial (@$!%*?&)",
      });
    }

    const saltRounds = 10;
    const hashedPassword = await bcrypt.hash(newPassword, saltRounds);

    await pool.execute(
      "UPDATE usuarios SET password = ?, actualizado_en = NOW() WHERE id = ?",
      [hashedPassword, req.user.id]
    );

    res.json({ message: "Contraseña cambiada correctamente" });
  } catch (error) {
    console.error("Error cambiando contraseña:", error);
    res.status(500).json({ error: "Error del servidor" });
  }
});

// Comentarios
app.get("/api/comments", async (req, res) => {
  try {
    const [rows] = await pool.execute(
      `SELECT c.*, u.nombre as usuario_nombre, u.foto as usuario_foto 
       FROM comentarios_proyecto c 
       LEFT JOIN usuarios u ON c.usuario_id = u.id 
       ORDER BY c.creado_en DESC`
    );

    res.json({ comments: rows });
  } catch (error) {
    console.error("Error obteniendo comentarios:", error);
    res.status(500).json({ error: "Error del servidor" });
  }
});

app.post("/api/comments", authenticateToken, async (req, res) => {
  try {
    const { comentario, calificacion } = req.body;

    if (!comentario || !calificacion) {
      return res
        .status(400)
        .json({ error: "Comentario y calificación son requeridos" });
    }

    if (calificacion < 1 || calificacion > 5) {
      return res
        .status(400)
        .json({ error: "La calificación debe estar entre 1 y 5" });
    }

    await pool.execute(
      "INSERT INTO comentarios_proyecto (usuario_id, comentario, calificacion, creado_en) VALUES (?, ?, ?, NOW())",
      [req.user.id, comentario, calificacion]
    );

    res.json({ message: "Comentario agregado correctamente" });
  } catch (error) {
    console.error("Error agregando comentario:", error);
    res.status(500).json({ error: "Error del servidor" });
  }
});

app.put("/api/comments/:id", authenticateToken, async (req, res) => {
  try {
    const { id } = req.params;
    const { comentario, calificacion } = req.body;

    const [commentRows] = await pool.execute(
      "SELECT * FROM comentarios_proyecto WHERE id = ? AND usuario_id = ?",
      [id, req.user.id]
    );

    if (commentRows.length === 0) {
      return res
        .status(404)
        .json({ error: "Comentario no encontrado o no autorizado" });
    }

    await pool.execute(
      "UPDATE comentarios_proyecto SET comentario = ?, calificacion = ?, creado_en = NOW() WHERE id = ?",
      [comentario, calificacion, id]
    );

    res.json({ message: "Comentario actualizado correctamente" });
  } catch (error) {
    console.error("Error actualizando comentario:", error);
    res.status(500).json({ error: "Error del servidor" });
  }
});

app.delete("/api/comments/:id", authenticateToken, async (req, res) => {
  try {
    const { id } = req.params;

    const [commentRows] = await pool.execute(
      "SELECT * FROM comentarios_proyecto WHERE id = ? AND usuario_id = ?",
      [id, req.user.id]
    );

    if (commentRows.length === 0) {
      return res
        .status(404)
        .json({ error: "Comentario no encontrado o no autorizado" });
    }

    await pool.execute("DELETE FROM comentarios_proyecto WHERE id = ?", [id]);

    res.json({ message: "Comentario eliminado correctamente" });
  } catch (error) {
    console.error("Error eliminando comentario:", error);
    res.status(500).json({ error: "Error del servidor" });
  }
});

// Videos
app.post("/api/videos/register", authenticateToken, async (req, res) => {
  try {
    const {
      youtube_video_id,
      titulo,
      descripcion,
      location_name,
      latitude,
      longitude,
    } = req.body;

    if (!youtube_video_id || !titulo) {
      return res
        .status(400)
        .json({ error: "ID de YouTube y título son requeridos" });
    }

    const [existingVideo] = await pool.execute(
      "SELECT * FROM videos WHERE youtube_video_id = ?",
      [youtube_video_id]
    );

    if (existingVideo.length > 0) {
      await pool.execute(
        "UPDATE videos SET vistas_totales = vistas_totales + 1 WHERE youtube_video_id = ?",
        [youtube_video_id]
      );

      return res.json({
        message: "Vistas del video actualizadas",
        video: existingVideo[0],
      });
    } else {
      const [result] = await pool.execute(
        `INSERT INTO videos (
          youtube_video_id, 
          titulo, 
          descripcion, 
          location_name, 
          latitude, 
          longitude, 
          vistas_totales, 
          creado_en
        ) VALUES (?, ?, ?, ?, ?, ?, 1, NOW())`,
        [
          youtube_video_id,
          titulo,
          descripcion?.substring(0, 1000) || "",
          location_name,
          latitude,
          longitude,
        ]
      );

      const [newVideo] = await pool.execute(
        "SELECT * FROM videos WHERE id = ?",
        [result.insertId]
      );

      return res.status(201).json({
        message: "Video registrado correctamente",
        video: newVideo[0],
      });
    }
  } catch (error) {
    console.error("Error registrando video:", error);
    res.status(500).json({ error: "Error del servidor" });
  }
});

app.get("/api/videos/history", authenticateToken, async (req, res) => {
  try {
    const [rows] = await pool.execute(
      `SELECT * FROM videos 
       WHERE vistas_totales > 0 
       ORDER BY creado_en DESC`
    );

    res.json(rows);
  } catch (error) {
    console.error("Error obteniendo historial:", error);
    res.status(500).json({ error: "Error al obtener el historial" });
  }
});

app.delete("/api/videos/history", authenticateToken, async (req, res) => {
  try {
    await pool.execute("DELETE FROM videos WHERE vistas_totales > 0");

    res.json({ message: "Historial limpiado correctamente" });
  } catch (error) {
    console.error("Error limpiando historial:", error);
    res.status(500).json({ error: "Error al limpiar el historial" });
  }
});

app.get("/api/videos/stats", authenticateToken, async (req, res) => {
  try {
    const [totalVideos] = await pool.execute(
      "SELECT COUNT(*) as total FROM videos WHERE vistas_totales > 0"
    );

    const [topLocations] = await pool.execute(
      `SELECT location_name, COUNT(*) as count 
       FROM videos 
       WHERE location_name IS NOT NULL AND location_name != ''
       GROUP BY location_name 
       ORDER BY count DESC 
       LIMIT 5`
    );

    res.json({
      totalVideos: totalVideos[0].total,
      topLocations,
    });
  } catch (error) {
    console.error("Error obteniendo estadísticas:", error);
    res.status(500).json({ error: "Error del servidor" });
  }
});

// Logout
app.post("/auth/logout", (req, res) => {
  req.logout(() => {
    res.json({ message: "Sesión cerrada" });
  });
});

// Ruta de prueba
app.get("/", (req, res) => {
  res.send("Servidor GeoTube funcionando");
});

// Manejo de errores
app.use((error, req, res, next) => {
  console.error("Error no manejado:", error);
  res.status(500).json({ error: "Error interno del servidor" });
});

// Iniciar servidor
const PORT = process.env.PORT || 5000;
app.listen(PORT, () => {
  console.log(`Servidor corriendo en puerto ${PORT}`);
  console.log(
    `Frontend: ${process.env.FRONTEND_URL || "http://localhost:5173"}`
  );
  console.log(`Google callback: ${GOOGLE_CALLBACK_URL}`);
  console.log(`MySQL conectado a: ${process.env.DB_NAME || "DATABASE_URL"}`);
});
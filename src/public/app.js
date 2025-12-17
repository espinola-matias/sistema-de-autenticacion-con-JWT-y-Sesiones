// variable de entorno, para adjuntar en peticiones
let csrftoken = null;

// atajo para seleccionar elemntos dom con selector css
const $ = (s) => document.querySelector(s);

function mostrarMensaje(texto) {
  $('#mensaje').textContent = texto;
}

function limpiarTabla() {
  const tbody = $('#tbUsers tbody');
  if (tbody) tbody.innerHTML = '';
}

// crea una fila tr, con 3 celdas id, correo, rol 
function renderUsuarios(lista) {
  const tbody = $('#tbUsers tbody');
  limpiarTabla();
  (lista || []).forEach(u => {
    const tr = document.createElement('tr');
    tr.innerHTML = `<td>${u.id}</td><td>${u.correo}</td><td>${u.rol}</td>`;
    tbody.appendChild(tr);
  });
}

// devuelve true si el metodo requiere token csrf
function needsCsrf(m) { return !['GET','HEAD','OPTIONS'].includes(m.toUpperCase()); }

// pide al servidor el token csrf 
async function getCSRF() {
  const r = await fetch('/auth/csrf', { credentials: 'include' });
  const j = await r.json().catch(() => ({}));
  csrftoken = j.csrftoken || null;
}

// Si el metodo requiere CSRF, se asegura de tener csrftoken y lo pone en el header X-CSRF-Token
async function doFetch(path, { method='GET', headers={}, body=null } = {}) {
  const h = { ...headers };
  if (needsCsrf(method)) {
    if (!csrftoken) await getCSRF();
    if (csrftoken) h['X-CSRF-Token'] = csrftoken;
  }
  if (body && !h['Content-Type']) h['Content-Type'] = 'application/json';

  const res = await fetch(path, {
    method,
    headers: h,
    body: body ? JSON.stringify(body) : null,
    credentials: 'include'
  });

  let data;
  const txt = await res.text();
  try { data = JSON.parse(txt); } catch { data = txt; }

  return { ok: res.ok, status: res.status, data };
}

//  Acciones
// toma el formulario y hace un post a la ruta registro 

async function registrar() {
  const correo = $('#regCorreo').value.trim();
  const contraseña = $('#regClave').value;

  const r = await doFetch('/auth/registrar', {
    method: 'POST',
    body: { correo, contraseña }
  });

  if (r.ok) {
    mostrarMensaje(`Registro exitoso: ${correo}`);
    await getCSRF(); // refrescar token por si rota tras mutación
  } else {
    const err = (r.data && (r.data.error || r.data.mensaje)) || 'No se pudo registrar';
    mostrarMensaje(`Error: ${err}`);
  }
}

// hace el login modo sesion, valida y envia la cookie sid
async function loginSesion() {
  const correo = $('#loginCorreo').value.trim();
  const contraseña = $('#loginClave').value;

  const r = await doFetch('/auth/iniciar-sesion', {
    method: 'POST',
    body: { correo, contraseña, modo: 'sesion' }
  });

  if (!r.ok) {
    const err = (r.data && (r.data.error || r.data.mensaje)) || 'Credenciales inválidas';
    mostrarMensaje(`Error: ${err}`);
    return;
  }

  // Obtener datos del usuario logueado
  const yo = await doFetch('/auth/yo', { method: 'GET' });
  if (yo.ok && yo.data && yo.data.yo) {
    const { correo: c, rol } = yo.data.yo;

    // Cargar lista de usuarios
    if (rol === 'ADMIN') {
      mostrarMensaje(`Bienvenido: ${c} (ADMIN)`);
      const ru = await doFetch('/auth/admin/usuarios', { method: 'GET' });
      if (ru.ok && ru.data && ru.data.usuarios) {
        renderUsuarios(ru.data.usuarios);
        $('#adminPanel').classList.remove('hidden');
      } else {
        $('#adminPanel').classList.add('hidden');
      }
    } else {
      // Usuario normal
      mostrarMensaje(`Bienvenido: ${c} (${rol})`);
      $('#adminPanel').classList.add('hidden');
      limpiarTabla();
    }
  } else {
    mostrarMensaje('No se pudo obtener el perfil.');
  }
}

async function cerrarSesion() {
  const r = await doFetch('/auth/cerrar-sesion', { method: 'POST' });
  if (r.ok) {
    mostrarMensaje('Sesión cerrada');
  } else {
    const err = (r.data && (r.data.error || r.data.mensaje)) || 'No se pudo cerrar la sesión';
    mostrarMensaje(`Error: ${err}`);
  }
  $('#adminPanel').classList.add('hidden');
  limpiarTabla();
  await getCSRF(); // nuevo token tras cerrar
}

// Eventos, asocia los botones con la interfaz
$('#btnRegistrar').addEventListener('click', registrar);
$('#btnLoginSesion').addEventListener('click', loginSesion);
$('#btnCerrarSesion').addEventListener('click', cerrarSesion);

// ===== Inicio =====
window.addEventListener('load', async () => {
  await getCSRF(); // listo para enviar POST con cookies + CSRF
});

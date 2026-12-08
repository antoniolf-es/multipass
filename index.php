<?php
// Front controller: unico punto de entrada PHP del subdominio (.htaccess
// redirige aqui toda peticion que no sea un fichero real).
//
// Dos niveles de acceso:
//   1) Admin: contrasena (ADMIN_PASS) -> cookie mp_device (30 dias) + devices.admin
//   2) Cuentas Google: hasta MAX_SLOTS cuentas simultaneas por navegador
//      (slot 1..N), tokens en la tabla accounts, que persisten dias aunque
//      el hosting purgue sesiones.
// La sesion PHP solo guarda el state anti-CSRF del flujo OAuth.

declare(strict_types=1);

session_set_cookie_params([
    'httponly' => true,
    'samesite' => 'Lax',
    'secure'   => (($_SERVER['HTTPS'] ?? '') !== '' && $_SERVER['HTTPS'] !== 'off'),
]);
session_start();

require __DIR__ . '/lib/env.php';
require __DIR__ . '/lib/db.php';
require __DIR__ . '/lib/http.php';
require __DIR__ . '/lib/google_auth.php';
require __DIR__ . '/lib/gmail.php';
require __DIR__ . '/lib/yahoo_imap.php';

// --- Helpers de respuesta ---

function responder_json(array $datos, int $codigo = 200): never
{
    http_response_code($codigo);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode($datos);
    exit;
}

function redirect_to(string $url): never
{
    header('Location: ' . $url, true, 302);
    exit;
}

/** 401 JSON si el dispositivo no es admin (contrasena sin validar todavia). */
function require_admin(): void
{
    if (!is_admin()) {
        responder_json(['error' => 'No autenticado. Entra con la contrasena primero.'], 401);
    }
    refresh_device_cookie(); // ventana deslizante de 30 dias
}

// Exige admin y al menos una cuenta conectada.
function require_auth(): void
{
    require_admin();
    if (current_accounts() === []) {
        responder_json(['error' => 'No autenticado. Conecta una cuenta de Google primero.'], 401);
    }
}

// --- Router minimo ---

try {
    $metodo = $_SERVER['REQUEST_METHOD'];
    $ruta   = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?: '/';

    // La UI (login de admin -> panel de cuentas -> bandeja; todo client-side)
    if ($metodo === 'GET' && ($ruta === '/' || $ruta === '/index.html')) {
        header('Content-Type: text/html; charset=utf-8');
        readfile(__DIR__ . '/index.html');
        exit;
    }

    // Recursos estaticos de assets/ (estilo.css, multipass.svg...). En el
    // hosting los sirve LiteSpeed directamente (.htaccess); esta ruta es para
    // el servidor embebido (php -S), que pasa todo por el router.
    if ($metodo === 'GET' && preg_match('#^/assets/([A-Za-z0-9._-]+)$#', $ruta, $m) === 1) {
        $fichero = __DIR__ . '/assets/' . $m[1];
        $tipos = [
            'css' => 'text/css',
            'svg' => 'image/svg+xml',
            'png' => 'image/png',
            'ico' => 'image/x-icon',
        ];
        $ext = strtolower(pathinfo($fichero, PATHINFO_EXTENSION));
        if (is_file($fichero) && isset($tipos[$ext])) {
            header('Content-Type: ' . $tipos[$ext] . '; charset=utf-8');
            readfile($fichero);
            exit;
        }
    }

    // Pagina de Yahoo (bandeja IMAP; mismo login de admin compartido por cookie)
    if ($metodo === 'GET' && $ruta === '/yahoo') {
        header('Content-Type: text/html; charset=utf-8');
        readfile(__DIR__ . '/yahoo.html');
        exit;
    }

    // --- Login de administrador ---

    if ($ruta === '/admin/login') {
        if ($metodo !== 'POST') {
            responder_json(['error' => 'Ruta no encontrada.'], 404);
        }

        $esperada = env('ADMIN_PASS');
        if ($esperada === null || $esperada === '') {
            error_log('Falta ADMIN_PASS en .env');
            responder_json(['error' => 'Configuracion incompleta (mira el log del servidor).'], 500);
        }

        $datos    = json_decode((string) file_get_contents('php://input'), true) ?: [];
        $password = (string) ($datos['password'] ?? '');

        // Acepta la contrasena en claro o un hash de password_hash() ($2y$/$argon2)
        $valida = (str_starts_with($esperada, '$2y$') || str_starts_with($esperada, '$argon2'))
            ? password_verify($password, $esperada)
            : hash_equals($esperada, $password);

        if (!$valida) {
            sleep(1); // frena un poco la fuerza bruta
            responder_json(['error' => 'Contrasena incorrecta.'], 401);
        }

        login_admin();
        responder_json(['ok' => true]);
    }

    // --- Cuentas de Google (multi-slot) ---

    // Inicia el consentimiento para un slot concreto (?slot=N, por defecto 1)
    if ($metodo === 'GET' && $ruta === '/auth/google') {
        require_admin();

        $slot = (int) ($_GET['slot'] ?? 1);
        if (!slot_valido($slot)) {
            responder_json(['error' => 'Slot no valido.'], 404);
        }

        try {
            redirect_to(build_auth_url($slot));
        } catch (RuntimeException $e) {
            error_log('Error generando URL de OAuth: ' . $e->getMessage());
            http_response_code(500);
            exit('Configuracion OAuth incompleta (mira el log del servidor).');
        }
    }

    if ($metodo === 'GET' && $ruta === '/oauth2callback') {
        require_admin();

        $code  = (string) ($_GET['code'] ?? '');
        $state = (string) ($_GET['state'] ?? '');

        if ($state === '' || $state !== ($_SESSION['oauth_state'] ?? null)) {
            http_response_code(400);
            exit('State invalido, posible CSRF. Intenta de nuevo.');
        }

        // El state lleva el slot ("slot:nonce"): hacia que cuenta va este consentimiento
        $partes = parse_oauth_state($state);
        if ($partes === null || !slot_valido($partes[0])) {
            http_response_code(400);
            exit('State invalido: slot desconocido. Intenta de nuevo.');
        }
        $slot = $partes[0];

        try {
            $tokens = exchange_code_for_tokens($code);

            // Perfil para saber que cuenta se ha conectado (no bloquea el flujo)
            $email = null;
            try {
                $perfil = gmail_get_profile($tokens['access_token']);
                $email  = $perfil['emailAddress'] ?? null;
            } catch (RuntimeException $e) {
                error_log('Sin email del perfil: ' . $e->getMessage());
            }

            upsert_account($tokens, $email, $slot);
            redirect_to('/'); // vuelve a la UI, ya autenticado
        } catch (RuntimeException $e) {
            error_log('Error obteniendo token: ' . $e->getMessage());
            http_response_code(500);
            exit('Error al autenticar con Google.');
        }
    }

    if ($metodo === 'GET' && $ruta === '/auth/status') {
        $cuentas = is_admin() ? current_accounts() : [];
        responder_json([
            'admin'         => is_admin(),
            'authenticated' => $cuentas !== [],
            'accounts'      => array_map(
                fn (array $c): array => ['slot' => (int) $c['slot'], 'provider' => $c['provider'], 'email' => $c['email']],
                $cuentas
            ),
        ]);
    }

    if ($metodo === 'POST' && $ruta === '/auth/logout') {
        // Logout suave: baja el flag de admin del dispositivo pero conserva sus
        // cuentas y tokens en la BD -> volver a entrar = solo la contrasena.
        admin_logout();
        unset($_SESSION['oauth_state']);
        responder_json(['ok' => true]);
    }

    // Desconexion de UNA cuenta (slot): borra sus tokens.
    // Diferente del logout: reconectar exige consentir de nuevo.
    if ($metodo === 'POST' && $ruta === '/auth/disconnect') {
        require_admin();

        $datos = json_decode((string) file_get_contents('php://input'), true) ?: [];
        $slot  = (int) ($datos['slot'] ?? 0);

        if (!slot_valido($slot) || current_account($slot) === null) {
            responder_json(['error' => 'Ese slot no tiene ninguna cuenta conectada.'], 404);
        }

        delete_account($slot);
        responder_json(['ok' => true]);
    }

    // --- Gmail ---

    // Bandeja fusionada de todas las cuentas conectadas. Cada mensaje lleva
    // su slot y un id compuesto "{slot}:{idGmail}". Si una cuenta falla, se
    // listan las sanas y se informa en errors[].
    if ($metodo === 'GET' && $ruta === '/api/messages/unread') {
        require_auth();

        $mensajes = [];
        $errores  = [];
        foreach (current_accounts() as $cuenta) {
            $slot = (int) $cuenta['slot'];
            try {
                $lote = gmail_list_unread(valid_access_token($slot));
                foreach ($lote['messages'] as $msg) {
                    $msg['id']   = $slot . ':' . $msg['id'];
                    $msg['slot'] = $slot;
                    $mensajes[] = $msg;
                }
            } catch (RuntimeException $e) {
                error_log("Error listando mensajes (slot $slot): " . $e->getMessage());
                $errores[] = ['slot' => $slot, 'error' => $e->getMessage()];
            }
        }

        responder_json(['count' => count($mensajes), 'messages' => $mensajes, 'errors' => $errores]);
    }

    // /api/messages/{slot}:{idGmail}(/read|/unread|/delete)
    if (preg_match('#^/api/messages/([1-9]\d*):([A-Za-z0-9_-]+)(?:/(read|unread|delete))?$#', $ruta, $m) === 1) {
        $slot   = (int) $m[1];
        $idMsg  = $m[2];
        $accion = $m[3] ?? '';

        $es_valida =
            ($metodo === 'GET' && $accion === '') ||
            ($metodo === 'POST' && ($accion === 'read' || $accion === 'unread' || $accion === 'delete'));

        if (!$es_valida) {
            responder_json(['error' => 'Ruta no encontrada.'], 404);
        }

        require_admin();

        // Cada operacion va contra la cuenta de un slot concreto
        if (!slot_valido($slot) || current_account($slot) === null) {
            responder_json(['error' => 'Ese slot no tiene ninguna cuenta conectada.'], 404);
        }

        try {
            $token = valid_access_token($slot);
            if ($accion === '') {
                responder_json(gmail_get_message($token, $idMsg));
            }
            if ($accion === 'read') {
                gmail_mark_read($token, $idMsg);
                responder_json(['ok' => true]);
            }
            if ($accion === 'unread') {
                gmail_mark_unread($token, $idMsg);
                responder_json(['ok' => true]);
            }
            gmail_trash_message($token, $idMsg);
            responder_json(['ok' => true]);
        } catch (RuntimeException $e) {
            $errores = [
                ''       => 'No se pudo obtener el mensaje.',
                'read'   => 'No se pudo marcar como leido.',
                'unread' => 'No se pudo marcar como no leido.',
                'delete' => 'No se pudo eliminar el mensaje.',
            ];
            error_log("Error en /api/messages (slot $slot): " . $e->getMessage());
            responder_json(['error' => $errores[$accion]], 500);
        }
    }

    // --- Yahoo (IMAP: credenciales fijas en .env, sin BD ni consentimiento) ---

    if ($metodo === 'GET' && $ruta === '/api/yahoo/status') {
        require_admin();

        $cuentas = [];
        for ($s = 1; $s <= YAHOO_SLOTS; $s++) {
            $cuentas[] = ['slot' => $s, 'email' => yahoo_cuenta($s)['email'] ?? null];
        }
        responder_json(['accounts' => $cuentas]);
    }

    // Bandeja fusionada de las cuentas Yahoo configuradas (ids compuestos slot:uid).
    // Una cuenta caida no tumba la bandeja: se informa en errors[].
    if ($metodo === 'GET' && $ruta === '/api/yahoo/messages/unread') {
        require_admin();

        $mensajes = [];
        $errores  = [];
        for ($s = 1; $s <= YAHOO_SLOTS; $s++) {
            if (yahoo_cuenta($s) === null) {
                continue; // sin credenciales: ni lista ni error
            }
            try {
                $lote = yahoo_listar_no_leidos($s);
                foreach ($lote['messages'] as $msg) {
                    $msg['id']   = $s . ':' . $msg['id'];
                    $msg['slot'] = $s;
                    $mensajes[] = $msg;
                }
            } catch (RuntimeException $e) {
                error_log("Error listando Yahoo (slot $s): " . $e->getMessage());
                $errores[] = ['slot' => $s, 'error' => $e->getMessage()];
            }
        }

        responder_json(['count' => count($mensajes), 'messages' => $mensajes, 'errors' => $errores]);
    }

    // /api/yahoo/messages/{slot}:{uid}(/read|/unread|/delete)
    if (preg_match('#^/api/yahoo/messages/([1-9]\d*):([0-9]+)(?:/(read|unread|delete))?$#', $ruta, $m) === 1) {
        $slot   = (int) $m[1];
        $uid    = $m[2];
        $accion = $m[3] ?? '';

        $es_valida =
            ($metodo === 'GET' && $accion === '') ||
            ($metodo === 'POST' && ($accion === 'read' || $accion === 'unread' || $accion === 'delete'));

        if (!$es_valida) {
            responder_json(['error' => 'Ruta no encontrada.'], 404);
        }

        require_admin();

        if ($slot < 1 || $slot > YAHOO_SLOTS || yahoo_cuenta($slot) === null) {
            responder_json(['error' => 'Ese slot no tiene ninguna cuenta de Yahoo configurada.'], 404);
        }

        try {
            if ($accion === '') {
                responder_json(yahoo_obtener_mensaje($slot, $uid));
            }
            if ($accion === 'read') {
                yahoo_marcar_leido($slot, $uid, true);
                responder_json(['ok' => true]);
            }
            if ($accion === 'unread') {
                yahoo_marcar_leido($slot, $uid, false);
                responder_json(['ok' => true]);
            }
            yahoo_eliminar($slot, $uid);
            responder_json(['ok' => true]);
        } catch (RuntimeException $e) {
            $errores = [
                ''       => 'No se pudo obtener el mensaje.',
                'read'   => 'No se pudo marcar como leido.',
                'unread' => 'No se pudo marcar como no leido.',
                'delete' => 'No se pudo eliminar el mensaje.',
            ];
            error_log("Error en /api/yahoo/messages (slot $slot): " . $e->getMessage());
            responder_json(['error' => $errores[$accion]], 500);
        }
    }

    // Cualquier otra ruta
    responder_json(['error' => 'Ruta no encontrada.'], 404);
} catch (RuntimeException $e) {
    // Red de seguridad: errores no capturados (p.ej. caida de la BD a mitad
    // de peticion) -> 500 JSON con log, sin volcar detalles al cliente.
    error_log('Error no capturado: ' . $e->getMessage());
    responder_json(['error' => 'Error interno.'], 500);
}

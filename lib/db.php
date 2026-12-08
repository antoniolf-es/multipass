<?php
// Base de datos (PDO) e identidad del dispositivo/navegador.
//
// La cookie mp_device identifica al navegador durante 30 dias (ventana
// deslizante); en la BD solo se guarda su sha256. La fuente de verdad de los
// tokens de Google es la tabla `accounts`: una fila por SLOT (1..MAX_SLOTS)
// por dispositivo, para varias cuentas simultaneas. La sesion PHP solo guarda
// el state anti-CSRF del flujo OAuth.

const DEVICE_COOKIE      = 'mp_device';
const DEVICE_COOKIE_DAYS = 30;
const PROVIDER_GMAIL     = 'gmail';
const MAX_SLOTS          = 2; // cuentas simultaneas por navegador (ampliable)

/** PDO singleton (utf8mb4, excepciones). */
function db(): PDO
{
    static $pdo = null;
    if ($pdo === null) {
        $dsn = sprintf(
            'mysql:host=%s;port=%s;dbname=%s;charset=utf8mb4',
            env_required('DB_HOST'),
            env('DB_PORT', '3306'),
            env_required('DB_NAME')
        );
        try {
            $pdo = new PDO($dsn, env_required('DB_USER'), env_required('DB_PASSWORD'), [
                PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
                PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
            ]);
        } catch (PDOException $e) {
            throw new RuntimeException('No se pudo conectar a la base de datos: revisa DB_* en .env');
        }
    }

    return $pdo;
}

/** Cookie del dispositivo actual (64 hex) o '' si no existe o no es valida. */
function device_cookie(): string
{
    $token = $_COOKIE[DEVICE_COOKIE] ?? '';
    return preg_match('/^[0-9a-f]{64}$/', $token) === 1 ? $token : '';
}

/** (Re)emite la cookie del dispositivo con la ventana de 30 dias. */
function set_device_cookie(string $token): void
{
    setcookie(DEVICE_COOKIE, $token, [
        'expires'  => time() + DEVICE_COOKIE_DAYS * 86400,
        'path'     => '/',
        'secure'   => (($_SERVER['HTTPS'] ?? '') !== '' && $_SERVER['HTTPS'] !== 'off'),
        'httponly' => true,
        'samesite' => 'Lax',
    ]);
}

/** Fila del dispositivo actual (devices) o null si no hay cookie valida. */
function current_device(): ?array
{
    static $device = false; // cache por peticion; false = aun no consultado
    if ($device !== false) {
        return $device;
    }

    $token = device_cookie();
    if ($token === '') {
        $device = null;
        return null;
    }

    $stmt = db()->prepare('SELECT id, admin FROM devices WHERE token_hash = ?');
    $stmt->execute([hash('sha256', $token)]);
    $device = $stmt->fetch() ?: null;

    return $device;
}

/** El dispositivo actual es admin (contrasena ya validada)? */
function is_admin(): bool
{
    return (int) (current_device()['admin'] ?? 0) === 1;
}

/** Revalida la cookie del dispositivo (ventana deslizante de 30 dias). */
function refresh_device_cookie(): void
{
    $token = device_cookie();
    if ($token !== '') {
        set_device_cookie($token);
    }
}

/**
 * Login de admin: crea la fila del dispositivo si la cookie no la tiene
 * (nuevo navegador o BD vacia) y marca admin=1. Si ya existia, la reutiliza
 * conservando sus cuentas (re-login solo con contrasena).
 */
function login_admin(): void
{
    $token = device_cookie();
    if ($token === '') {
        $token = bin2hex(random_bytes(32));
    }
    $hash = hash('sha256', $token);

    $stmt = db()->prepare('SELECT id FROM devices WHERE token_hash = ?');
    $stmt->execute([$hash]);
    if ($stmt->fetch() !== false) {
        db()->prepare('UPDATE devices SET admin = 1 WHERE token_hash = ?')->execute([$hash]);
    } else {
        db()->prepare('INSERT INTO devices (token_hash, admin) VALUES (?, 1)')->execute([$hash]);
    }

    set_device_cookie($token);
}

/** Logout suave: baja el flag de admin pero conserva las cuentas y tokens. */
function admin_logout(): void
{
    $device = current_device();
    if ($device !== null) {
        db()->prepare('UPDATE devices SET admin = 0 WHERE id = ?')->execute([$device['id']]);
    }
}

/** Slot de cuenta valido (1..MAX_SLOTS)? */
function slot_valido(int $slot): bool
{
    return $slot >= 1 && $slot <= MAX_SLOTS;
}

/** Cuenta del slot indicado para el dispositivo actual (tokens decodificados) o null. */
function current_account(int $slot): ?array
{
    $device = current_device();
    if ($device === null) {
        return null;
    }

    $stmt = db()->prepare('SELECT id, slot, provider, email, tokens FROM accounts WHERE device_id = ? AND slot = ?');
    $stmt->execute([$device['id'], $slot]);
    $cuenta = $stmt->fetch() ?: null;
    if ($cuenta !== null) {
        $cuenta['tokens'] = json_decode((string) $cuenta['tokens'], true) ?: [];
    }

    return $cuenta;
}

/** Todas las cuentas del dispositivo actual (tokens incluidos), ordenadas por slot. */
function current_accounts(): array
{
    $device = current_device();
    if ($device === null) {
        return [];
    }

    $stmt = db()->prepare('SELECT id, slot, provider, email, tokens FROM accounts WHERE device_id = ? ORDER BY slot');
    $stmt->execute([$device['id']]);
    $cuentas = $stmt->fetchAll() ?: [];
    foreach ($cuentas as &$cuenta) {
        $cuenta['tokens'] = json_decode((string) $cuenta['tokens'], true) ?: [];
    }

    return $cuentas;
}

/** Guarda (upsert) los tokens de un slot para el dispositivo actual. */
function upsert_account(array $tokens, ?string $email, int $slot): void
{
    $device = current_device();
    if ($device === null) {
        throw new RuntimeException('Sin dispositivo: valida la contrasena primero');
    }

    db()->prepare(
        'INSERT INTO accounts (device_id, slot, provider, email, tokens)
         VALUES (?, ?, ?, ?, ?)
         ON DUPLICATE KEY UPDATE provider = VALUES(provider), email = VALUES(email), tokens = VALUES(tokens)'
    )->execute([$device['id'], $slot, PROVIDER_GMAIL, $email, json_encode($tokens)]);
}

/** Borra la cuenta del slot indicado (desconexion de esa sola cuenta). */
function delete_account(int $slot): void
{
    $device = current_device();
    if ($device !== null) {
        db()->prepare('DELETE FROM accounts WHERE device_id = ? AND slot = ?')->execute([$device['id'], $slot]);
    }
}

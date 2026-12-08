<?php
// Flujo OAuth2 de Google a mano (sustituye a la libreria googleapis de Node).
// Los tokens se guardan en la tabla `accounts` por SLOT del dispositivo
// (varias cuentas simultaneas). El state anti-CSRF lleva el slot embebido
// ("slot:nonce") para que el callback sepa donde guardar el consentimiento.

const GOOGLE_AUTH_URL  = 'https://accounts.google.com/o/oauth2/v2/auth';
const GOOGLE_TOKEN_URL = 'https://oauth2.googleapis.com/token';

// Scope minimo: leer y cambiar etiquetas (marcar leido/no leido, papelera).
// No permite borrado permanente ni enviar correo.
const GOOGLE_SCOPES = 'https://www.googleapis.com/auth/gmail.modify';

/** URL de consentimiento para el slot dado (state = "slot:nonce"). */
function build_auth_url(int $slot): string
{
    $_SESSION['oauth_state'] = $slot . ':' . bin2hex(random_bytes(16));

    return GOOGLE_AUTH_URL . '?' . http_build_query([
        'client_id'     => env_required('GOOGLE_CLIENT_ID'),
        'redirect_uri'  => env_required('GOOGLE_REDIRECT_URI'),
        'response_type' => 'code',
        'scope'         => GOOGLE_SCOPES,
        'access_type'   => 'offline', // necesario para recibir refresh_token
        'prompt'        => 'consent', // fuerza refresh_token aunque ya se autorizo antes
        'state'         => $_SESSION['oauth_state'],
    ]);
}

/** Divide el state "slot:nonce" en [slot, nonce]; null si malformado. */
function parse_oauth_state(string $state): ?array
{
    if (preg_match('/^([1-9]\d*):([0-9a-f]{32})$/', $state, $m) !== 1) {
        return null;
    }

    return [(int) $m[1], $m[2]];
}

/** Intercambia el code de consentimiento por un array de tokens normalizado. */
function exchange_code_for_tokens(string $code): array
{
    [$codigo, $respuesta] = http_post_form(GOOGLE_TOKEN_URL, [
        'code'          => $code,
        'client_id'     => env_required('GOOGLE_CLIENT_ID'),
        'client_secret' => env_required('GOOGLE_CLIENT_SECRET'),
        'redirect_uri'  => env_required('GOOGLE_REDIRECT_URI'),
        'grant_type'    => 'authorization_code',
    ]);

    if ($codigo !== 200 || empty($respuesta['access_token'])) {
        $detalle = $respuesta['error_description'] ?? ($respuesta['error'] ?? "codigo HTTP $codigo");
        throw new RuntimeException("Error obteniendo token: $detalle");
    }

    return [
        'access_token'  => (string) $respuesta['access_token'],
        'refresh_token' => $respuesta['refresh_token'] ?? null,
        'expira_en'     => time() + (int) ($respuesta['expires_in'] ?? 3600),
    ];
}

/**
 * Access token valido para la cuenta del slot indicado. Si caduca en menos
 * de 60 segundos lo refresca contra Google y actualiza la BD (la libreria
 * googleapis de Node hacia esto sola).
 */
function valid_access_token(int $slot): string
{
    $cuenta = current_account($slot);
    if ($cuenta === null) {
        throw new RuntimeException("No hay cuenta conectada en el slot $slot");
    }

    $tokens = $cuenta['tokens'];
    if (($tokens['expira_en'] ?? 0) - 60 > time()) {
        return (string) $tokens['access_token'];
    }
    if (empty($tokens['refresh_token'])) {
        throw new RuntimeException("access_token caducado y sin refresh_token en el slot $slot: reconecta la cuenta");
    }

    [$codigo, $respuesta] = http_post_form(GOOGLE_TOKEN_URL, [
        'client_id'     => env_required('GOOGLE_CLIENT_ID'),
        'client_secret' => env_required('GOOGLE_CLIENT_SECRET'),
        'refresh_token' => $tokens['refresh_token'],
        'grant_type'    => 'refresh_token',
    ]);
    if ($codigo !== 200 || empty($respuesta['access_token'])) {
        // Google suele dar poca info en error_description ("Bad Request");
        // el campo "error" (invalid_grant, invalid_client...) es el util.
        $partes = array_unique(array_filter([
            (string) ($respuesta['error'] ?? ''),
            (string) ($respuesta['error_description'] ?? ''),
        ], fn (string $p): bool => $p !== ''));
        $detalle = $partes === [] ? "codigo HTTP $codigo" : implode(': ', $partes);
        throw new RuntimeException("No se pudo refrescar el access_token del slot $slot ($detalle)");
    }

    $tokens = [
        'access_token'  => (string) $respuesta['access_token'],
        'refresh_token' => $tokens['refresh_token'], // el refresh no devuelve uno nuevo
        'expira_en'     => time() + (int) ($respuesta['expires_in'] ?? 3600),
    ];
    upsert_account($tokens, $cuenta['email'], $slot);

    return $tokens['access_token'];
}

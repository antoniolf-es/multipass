<?php
// Acceso directo a la REST de Gmail v1 con el access_token, sin libreria.

const GMAIL_API_BASE = 'https://gmail.googleapis.com/gmail/v1/users/me';
const BODY_UNAVAILABLE = '(No se pudo extraer el contenido del mensaje)';

/** Llamada base con Authorization: Bearer; lanza RuntimeException en errores HTTP. */
function gmail_request(string $metodo, string $url, ?array $cuerpo, string $token): array
{
    $headers = ["Authorization: Bearer $token"];
    if ($cuerpo !== null) {
        $headers[] = 'Content-Type: application/json';
    }

    [$codigo, $respuesta] = http_request_json($metodo, $url, $cuerpo === null ? null : json_encode($cuerpo), $headers);
    if ($codigo >= 400) {
        $detalle = $respuesta['error']['message'] ?? "codigo HTTP $codigo";
        throw new RuntimeException("Gmail API: $detalle");
    }

    return $respuesta ?? [];
}

/** Valor de una cabecera del mensaje ('(sin datos)' si no aparece, como en la version Node). */
function header_value(array $headers, string $nombre): string
{
    foreach ($headers as $h) {
        if (($h['name'] ?? '') === $nombre) {
            return $h['value'] ?? '(sin datos)';
        }
    }

    return '(sin datos)';
}

/** Perfil de la cuenta (users.getProfile) para conocer el email conectado. */
function gmail_get_profile(string $token): array
{
    return gmail_request('GET', GMAIL_API_BASE . '/profile', null, $token);
}

/** Lista los correos no leidos de la bandeja (max. 25) con su metadata basica. */
function gmail_list_unread(string $token): array
{
    $respuesta = gmail_request('GET', GMAIL_API_BASE . '/messages?' . http_build_query([
        'q'          => 'is:unread in:inbox',
        'maxResults' => 25,
    ]), null, $token);

    $ids = array_column($respuesta['messages'] ?? [], 'id');

    // Sin Promise.all en PHP: las 25 llamadas de metadata van en bucle.
    $mensajes = [];
    foreach ($ids as $id) {
        // Google espera metadataHeaders repetido como parametro, no como array.
        $query = 'format=metadata&' . implode('&', array_map(
            fn (string $h) => 'metadataHeaders=' . rawurlencode($h),
            ['From', 'Subject', 'Date']
        ));

        $msg = gmail_request('GET', GMAIL_API_BASE . '/messages/' . rawurlencode($id) . '?' . $query, null, $token);

        $headers = $msg['payload']['headers'] ?? [];
        $mensajes[] = [
            'id'       => $msg['id'] ?? $id,
            'threadId' => $msg['threadId'] ?? '',
            'from'     => header_value($headers, 'From'),
            'subject'  => header_value($headers, 'Subject'),
            'date'     => header_value($headers, 'Date'),
            'snippet'  => $msg['snippet'] ?? '',
        ];
    }

    return ['count' => count($mensajes), 'messages' => $mensajes];
}

/** Cuerpo completo de un mensaje (para el popup de lectura). */
function gmail_get_message(string $token, string $id): array
{
    $msg = gmail_request('GET', GMAIL_API_BASE . '/messages/' . rawurlencode($id) . '?format=full', null, $token);

    $headers = $msg['payload']['headers'] ?? [];

    return [
        'id'      => $msg['id'] ?? $id,
        'from'    => header_value($headers, 'From'),
        'subject' => header_value($headers, 'Subject'),
        'date'    => header_value($headers, 'Date'),
        'body'    => extract_body($msg['payload'] ?? null),
    ];
}

/** Marca como leido (quita la etiqueta UNREAD). */
function gmail_mark_read(string $token, string $id): void
{
    gmail_request('POST', GMAIL_API_BASE . '/messages/' . rawurlencode($id) . '/modify', [
        'removeLabelIds' => ['UNREAD'],
    ], $token);
}

/** Marca como NO leido (anhade la etiqueta UNREAD). */
function gmail_mark_unread(string $token, string $id): void
{
    gmail_request('POST', GMAIL_API_BASE . '/messages/' . rawurlencode($id) . '/modify', [
        'addLabelIds' => ['UNREAD'],
    ], $token);
}

/** Elimina (mueve a la papelera de Gmail; NO borra permanentemente). */
function gmail_trash_message(string $token, string $id): void
{
    gmail_request('POST', GMAIL_API_BASE . '/messages/' . rawurlencode($id) . '/trash', null, $token);
}

/**
 * Extrae el cuerpo del payload del mensaje: prefiere text/html sobre
 * text/plain y busca en partes anidadas, igual que extractBody de server.js.
 */
function extract_body(?array $payload): string
{
    if ($payload === null) {
        return BODY_UNAVAILABLE;
    }

    if (!empty($payload['body']['data'])) {
        return decode_base64url($payload['body']['data']);
    }

    if (!empty($payload['parts'])) {
        $html  = null;
        $texto = null;
        foreach ($payload['parts'] as $parte) {
            if (($parte['mimeType'] ?? '') === 'text/html') {
                $html = $parte;
            } elseif (($parte['mimeType'] ?? '') === 'text/plain') {
                $texto = $parte;
            }
        }

        $elegida = $html ?? $texto;
        if ($elegida !== null && !empty($elegida['body']['data'])) {
            return decode_base64url($elegida['body']['data']);
        }

        // Busqueda recursiva por si hay partes anidadas (multipart/mixed, etc.)
        foreach ($payload['parts'] as $parte) {
            $anidado = extract_body($parte);
            if ($anidado !== BODY_UNAVAILABLE && $anidado !== '') {
                return $anidado;
            }
        }
    }

    return BODY_UNAVAILABLE;
}

/** Gmail devuelve los cuerpos en base64 URL-safe ('-' y '_' en vez de '+' y '/'). */
function decode_base64url(string $datos): string
{
    $decodificado = base64_decode(strtr($datos, '-_', '+/'));
    if ($decodificado === false || $decodificado === '') {
        return BODY_UNAVAILABLE;
    }

    return $decodificado;
}

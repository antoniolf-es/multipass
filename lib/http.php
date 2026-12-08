<?php
// Helpers minimos de HTTP con cURL para hablar con los endpoints de Google.
// Todas las respuestas se esperan en JSON.

function http_get_json(string $url, array $headers = []): array
{
    return http_request_json('GET', $url, null, $headers);
}

function http_post_json(string $url, array $datos, array $headers = []): array
{
    return http_request_json('POST', $url, json_encode($datos), $headers);
}

/** POST en application/x-www-form-urlencoded (el endpoint de token de Google lo exige). */
function http_post_form(string $url, array $params, array $headers = []): array
{
    return http_request_json(
        'POST',
        $url,
        http_build_query($params),
        array_merge($headers, ['Content-Type: application/x-www-form-urlencoded'])
    );
}

/**
 * Ejecuta una peticion con cURL y devuelve [codigo_http, array_json|null].
 * Lanza RuntimeException solo si falla la red (DNS, timeout...); los errores
 * HTTP (4xx/5xx) se devuelven como codigo para que decida cada llamador.
 */
function http_request_json(string $metodo, string $url, ?string $cuerpo, array $headers): array
{
    $ch = curl_init($url);
    curl_setopt_array($ch, [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_CUSTOMREQUEST   => $metodo,
        CURLOPT_HTTPHEADER      => array_merge(['Accept: application/json'], $headers),
        CURLOPT_TIMEOUT         => 30,
        CURLOPT_CONNECTTIMEOUT  => 10,
    ]);
    if ($cuerpo !== null) {
        curl_setopt($ch, CURLOPT_POSTFIELDS, $cuerpo);
    }

    $respuesta = curl_exec($ch);
    if ($respuesta === false) {
        $error = curl_error($ch);
        curl_close($ch);
        throw new RuntimeException("Error de red (cURL): $error");
    }

    $codigo = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
    curl_close($ch);

    $json = json_decode((string) $respuesta, true);

    return [$codigo, is_array($json) ? $json : null];
}

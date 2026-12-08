<?php
// Cliente IMAP minimo para Yahoo Mail, sobre sockets TLS y SIN extension imap
// (solo openssl, que ya requiere la app). Yahoo no ofrece API para cuentas
// personales: se accede a imap.mail.yahoo.com:993 con contrasenas de
// aplicacion (ver README, seccion Yahoo).
//
// Solo implementa lo que Multipass necesita:
//   LOGIN -> SELECT INBOX -> UID SEARCH UNSEEN -> UID FETCH (ENVELOPE + cuerpo)
//   -> UID STORE +/- \Seen -> mover a papelera (UID MOVE o COPY+DELETE+EXPUNGE)
//
// Las credenciales viven en .env (YAHOO{N}_ID / YAHOO{N}_PASS), no en la BD:
// cada peticion abre su propia sesion IMAP; no hay nada que persistir.

const YAHOO_IMAP_HOST   = 'imap.mail.yahoo.com';
const YAHOO_IMAP_PUERTO  = 993;
const YAHOO_SLOTS        = 2;     // cuentas fijas por .env (YAHOO1_*, YAHOO2_*)
const YAHOO_SNIPPET_BYTES = 4096; // primeros bytes del cuerpo para el snippet
const IMAP_LIT           = "\x01"; // delimitador interno de literales

/** Credenciales de un slot Yahoo desde .env (null si no esta configurado). */
function yahoo_cuenta(int $slot): ?array
{
    $id   = env("YAHOO{$slot}_ID");
    $pass = env("YAHOO{$slot}_PASS");
    if ($id === null || $pass === null || trim($id) === '' || $pass === '') {
        return null;
    }

    // Las app passwords se muestran con espacios; Yahoo las acepta sin ellos.
    return ['email' => trim($id), 'password' => str_replace(' ', '', $pass)];
}

/** Abre sesion IMAP (conecta, saludo, LOGIN, SELECT INBOX). */
function yahoo_conectar(int $slot): array
{
    $cuenta = yahoo_cuenta($slot);
    if ($cuenta === null) {
        throw new RuntimeException("Slot $slot sin credenciales YAHOO{$slot}_* en .env");
    }

    $stream = @stream_socket_client(
        'ssl://' . YAHOO_IMAP_HOST . ':' . YAHOO_IMAP_PUERTO,
        $errno,
        $errstr,
        15
    );
    if ($stream === false) {
        throw new RuntimeException("No se pudo conectar con " . YAHOO_IMAP_HOST . " ($errstr)");
    }
    stream_set_timeout($stream, 25);

    $imap = ['stream' => $stream, 'tag' => 0, 'caps' => '', 'trash' => null];

    $saludo = imap_leer_linea($imap);
    if ($saludo === null || !str_starts_with($saludo, '* OK')) {
        throw new RuntimeException('Saludo IMAP inesperado del servidor');
    }
    if (preg_match('/\[CAPABILITY ([^\]]+)\]/', $saludo, $m) === 1) {
        $imap['caps'] = $m[1];
    }

    imap_comando($imap, 'LOGIN ' . imap_quoted($cuenta['email']) . ' ' . imap_quoted($cuenta['password']));
    imap_comando($imap, 'SELECT INBOX');

    return $imap;
}

function yahoo_desconectar(array $imap): void
{
    if (!is_resource($imap['stream'] ?? null)) {
        return;
    }
    try {
        imap_comando($imap, 'LOGOUT');
    } catch (RuntimeException $e) {
        // Cerrar igualmente aunque LOGOUT falle
    }
    @fclose($imap['stream']);
}

/** Correos no leidos de INBOX para un slot (max. 25, los UID mas recientes). */
function yahoo_listar_no_leidos(int $slot): array
{
    $imap = yahoo_conectar($slot);
    try {
        $lineas = imap_comando($imap, 'UID SEARCH UNSEEN');

        $uids = [];
        foreach ($lineas as $l) {
            if (preg_match('/^\*\s+SEARCH\b(.*)$/i', trim($l), $m) === 1) {
                preg_match_all('/\d+/', $m[1], $nums);
                $uids = array_map('intval', $nums[0] ?? []);
            }
        }
        sort($uids, SORT_NUMERIC);
        $uids = array_slice($uids, -25);

        if ($uids === []) {
            return ['count' => 0, 'messages' => []];
        }

        // Un solo FETCH por lote; BODY.PEEK no marca como leido
        $lineas = imap_comando(
            $imap,
            'UID FETCH ' . implode(',', $uids) . ' (ENVELOPE BODY.PEEK[TEXT]<0.' . YAHOO_SNIPPET_BYTES . '>)'
        );

        $mensajes = [];
        foreach ($lineas as $l) {
            if (!str_starts_with($l, '* ') || !str_contains($l, 'FETCH')) {
                continue;
            }

            $interno = imap_fetch_items(imap_anidar(imap_tokens($l)));
            if ($interno === null) {
                continue;
            }

            $uid   = imap_texto(imap_valor($interno, 'UID'));
            $env   = imap_valor($interno, 'ENVELOPE');
            $sobre = is_array($env) ? imap_sobre($env) : null;
            $cuerpo = imap_texto(imap_valor($interno, 'BODY[TEXT]', true));

            if ($uid === '' || $sobre === null) {
                continue;
            }

            $mensajes[] = [
                'id'      => $uid,
                'from'    => $sobre['from'],
                'subject' => $sobre['subject'],
                'date'     => $sobre['date'],
                'snippet' => yahoo_snippet($cuerpo),
            ];
        }

        return ['count' => count($mensajes), 'messages' => $mensajes];
    } finally {
        yahoo_desconectar($imap);
    }
}

/** Mensaje completo por UID (cabeceras + cuerpo preferido html/texto). */
function yahoo_obtener_mensaje(int $slot, string $uid): array
{
    $imap = yahoo_conectar($slot);
    try {
        $lineas = imap_comando($imap, "UID FETCH $uid (ENVELOPE BODY.PEEK[])");

        $sobre = null;
        $raw   = '';
        foreach ($lineas as $l) {
            if (!str_starts_with($l, '* ') || !str_contains($l, 'FETCH')) {
                continue;
            }

            $interno = imap_fetch_items(imap_anidar(imap_tokens($l)));
            if ($interno === null) {
                continue;
            }

            $env = imap_valor($interno, 'ENVELOPE');
            if (is_array($env)) {
                $sobre = imap_sobre($env);
            }
            $cuerpo = imap_valor($interno, 'BODY[]', true);
            if ($cuerpo !== null) {
                $raw = imap_texto($cuerpo);
            }
        }

        if ($sobre === null || $raw === '') {
            throw new RuntimeException("UID $uid no encontrado en INBOX");
        }

        $mime = mime_parsear($raw);
        $cuerpo = $mime['html'] ?? ($mime['text'] ?? '(No se pudo extraer el contenido del mensaje)');

        return [
            'id'      => $uid,
            'from'    => $sobre['from'],
            'subject' => $sobre['subject'],
            'date'    => $sobre['date'],
            'body'    => $cuerpo,
        ];
    } finally {
        yahoo_desconectar($imap);
    }
}

/** Marca ($leido=true) o desmarca (\Seen) un mensaje por UID. */
function yahoo_marcar_leido(int $slot, string $uid, bool $leido): void
{
    $imap = yahoo_conectar($slot);
    try {
        $signo = $leido ? '+' : '-';
        imap_comando($imap, "UID STORE $uid {$signo}FLAGS (\\Seen)");
    } finally {
        yahoo_desconectar($imap);
    }
}

/** Mueve un mensaje a la papelera de Yahoo (NO lo borra permanentemente). */
function yahoo_eliminar(int $slot, string $uid): void
{
    $imap = yahoo_conectar($slot);
    try {
        $papelera = imap_papelera($imap);

        if (imap_tiene_cap($imap, 'MOVE')) {
            imap_comando($imap, 'UID MOVE ' . $uid . ' ' . imap_quoted($papelera));
            return;
        }

        // Fallback: copiar a papelera, marcar borrado y expurgar
        imap_comando($imap, 'UID COPY ' . $uid . ' ' . imap_quoted($papelera));
        imap_comando($imap, "UID STORE $uid +FLAGS (\\Deleted)");
        imap_comando($imap, 'EXPUNGE');
    } finally {
        yahoo_desconectar($imap);
    }
}

// --- Motor IMAP ---

/** Lee una linea del socket; null si la conexion se cierra. */
function imap_leer_linea(array $imap): ?string
{
    $linea = fgets($imap['stream']);
    return $linea === false ? null : $linea;
}

/**
 * Envia un comando y lee hasta su respuesta etiquetada. Las lineas con
 * literal ({N}\r\n + N bytes crudos) se completan leyendo los bytes y
 * envolviendolos con IMAP_LIT para que el tokenizer los vea como un token.
 * Devuelve las lineas logicas sin etiquetar ('* ...'). Lanza RuntimeException
 * ante respuestas NO/BAD o cierre de conexion a mitad de respuesta.
 */
function imap_comando(array &$imap, string $comando): array
{
    $tag = 'A' . str_pad((string) ++$imap['tag'], 3, '0', STR_PAD_LEFT);
    fwrite($imap['stream'], "$tag $comando\r\n");

    $lineas = [];
    while (true) {
        $linea = imap_leer_linea($imap);
        if ($linea === null) {
            throw new RuntimeException('Conexion IMAP cerrada a mitad de respuesta');
        }

        // Completar literales pendientes al final de la linea logica
        while (preg_match('/\{(\d+)\}\r\n$/', $linea, $m) === 1) {
            $linea = substr($linea, 0, -strlen($m[0])) . IMAP_LIT;

            $restan = (int) $m[1];
            while ($restan > 0) {
                $trozo = fread($imap['stream'], $restan);
                if ($trozo === false || $trozo === '') {
                    throw new RuntimeException('Conexion IMAP cerrada leyendo un literal');
                }
                $linea .= $trozo;
                $restan -= strlen($trozo);
            }
            $linea .= IMAP_LIT;

            $continuacion = imap_leer_linea($imap);
            if ($continuacion === null) {
                throw new RuntimeException('Conexion IMAP cerrada tras un literal');
            }
            $linea .= $continuacion;
        }

        if (str_starts_with($linea, $tag . ' ')) {
            $resultado = substr($linea, strlen($tag) + 1);
            if (!str_starts_with($resultado, 'OK')) {
                throw new RuntimeException('IMAP ' . trim($resultado));
            }
            return $lineas;
        }

        $lineas[] = $linea;
    }
}

/** String IMAP entrecomillado, con " y \ escapados. */
function imap_quoted(string $s): string
{
    return '"' . str_replace(['\\', '"'], ['\\\\', '\\"'], $s) . '"';
}

/** Capacidad anunciada por el servidor? (consulta CAPABILITY si hace falta). */
function imap_tiene_cap(array &$imap, string $cap): bool
{
    if (($imap['caps'] ?? '') === '') {
        try {
            foreach (imap_comando($imap, 'CAPABILITY') as $l) {
                if (preg_match('/^\* CAPABILITY (.+)$/i', trim($l), $m) === 1) {
                    $imap['caps'] = $m[1];
                    break;
                }
            }
        } catch (RuntimeException $e) {
            $imap['caps'] = '';
        }
    }

    $caps = preg_split('/\s+/', strtoupper((string) $imap['caps'])) ?: [];

    return in_array(strtoupper($cap), $caps, true);
}

/** Nombre de la carpeta papelera (atributo \Trash por LIST; fallback "Trash"). */
function imap_papelera(array &$imap): string
{
    if (is_string($imap['trash'])) {
        return $imap['trash'];
    }

    foreach (imap_comando($imap, 'LIST "" "*"') as $l) {
        // Grupo 1 = flags (\Trash...), grupo 2 = nombre de la carpeta
        if (preg_match('/^\* LIST \(([^)]*\\\\Trash[^)]*)\)\s+(?:"[^"]*"|NIL)\s+"((?:[^"\\\\]|\\\\.)*)"/', trim($l), $m) === 1) {
            $imap['trash'] = str_replace(['\\"', '\\\\'], ['"', '\\'], $m[2]);
            return $imap['trash'];
        }
    }

    $imap['trash'] = 'Trash';

    return $imap['trash'];
}

// --- Tokenizer/parser de respuestas FETCH ---

/**
 * Tokeniza una linea logica IMAP: '(' ')' , atoms, strings entrecomillados
 * (con escapes) y literales (delimitados por IMAP_LIT).
 * Devuelve tokens: '(' | ')' | ['a'|'q'|'lit', valor].
 */
function imap_tokens(string $linea): array
{
    $tokens = [];
    $n = strlen($linea);
    $i = 0;
    while ($i < $n) {
        $c = $linea[$i];

        if ($c === ' ' || $c === "\r" || $c === "\n") {
            $i++;
        } elseif ($c === '(' || $c === ')') {
            $tokens[] = $c;
            $i++;
        } elseif ($c === '"') {
            $i++;
            $v = '';
            while ($i < $n && $linea[$i] !== '"') {
                if ($linea[$i] === '\\' && $i + 1 < $n) {
                    $i++; // escape \" o \\
                }
                $v .= $linea[$i];
                $i++;
            }
            $i++;
            $tokens[] = ['q', $v];
        } elseif ($c === IMAP_LIT) {
            $fin = strpos($linea, IMAP_LIT, $i + 1);
            if ($fin === false) {
                $fin = $n;
            }
            $tokens[] = ['lit', substr($linea, $i + 1, $fin - $i - 1)];
            $i = $fin + 1;
        } else {
            // atomo: hasta espacio, parentesis, comilla o fin de linea
            $j = $i;
            while ($j < $n && !in_array($linea[$j], [' ', '(', ')', '"', "\r", "\n"], true)) {
                $j++;
            }
            $tokens[] = ['a', substr($linea, $i, $j - $i)];
            $i = $j;
        }
    }

    return $tokens;
}

/** Estructura anidada desde tokens: '( a b ( c ) )' -> [a, b, [c]]. */
function imap_anidar(array $tokens): array
{
    $pos = 0;

    return imap_anidar_rec($tokens, $pos);
}

function imap_anidar_rec(array $tokens, int &$pos): array
{
    $items = [];
    $total = count($tokens);
    while ($pos < $total) {
        $t = $tokens[$pos];
        $pos++;
        if ($t === '(') {
            $items[] = imap_anidar_rec($tokens, $pos);
        } elseif ($t === ')') {
            return $items;
        } else {
            $items[] = $t;
        }
    }

    return $items;
}

/** Lista interna de una respuesta '* N FETCH (...)'; null si no se encuentra. */
function imap_fetch_items(array $items): ?array
{
    for ($i = 0; $i + 1 < count($items); $i++) {
        if (is_array($items[$i]) && ($items[$i][0] ?? null) === 'a' && $items[$i][1] === 'FETCH') {
            $sig = $items[$i + 1];
            return is_array($sig) ? $sig : null;
        }
    }

    return null;
}

/** Valor que sigue a la clave atom indicada dentro de una lista de FETCH. */
function imap_valor(array $items, string $clave, bool $prefijo = false)
{
    for ($i = 0; $i + 1 < count($items); $i++) {
        $t = $items[$i];
        if (is_array($t) && ($t[0] ?? null) === 'a') {
            if (($prefijo && str_starts_with($t[1], $clave)) || (!$prefijo && $t[1] === $clave)) {
                return $items[$i + 1];
            }
        }
    }

    return null;
}

/** Texto de un token (atom, quoted o literal); '' para NIL o nulo. */
function imap_texto($token): string
{
    if (!is_array($token)) {
        return '';
    }
    if (($token[0] ?? '') === 'a' && strtoupper($token[1]) === 'NIL') {
        return '';
    }

    return (string) $token[1];
}

/** Extrae {date, from, subject} de una lista ENVELOPE ya anidada. */
function imap_sobre(array $items): array
{
    // ENVELOPE: (date subject from sender reply-to to cc bcc in-reply-to msg-id)
    $fecha  = imap_texto($items[0] ?? null);
    $asunto = imap_texto($items[1] ?? null);
    $from   = $items[2] ?? null;

    $remitente = '(sin datos)';
    if (is_array($from) && isset($from[0]) && is_array($from[0])) {
        $remitente = imap_direccion($from[0]);
    }

    return [
        'date'    => $fecha !== '' ? $fecha : '(sin datos)',
        'subject' => $asunto !== '' ? imap_decodificar_cabecera($asunto) : '(sin asunto)',
        'from'    => $remitente,
    ];
}

/** Direccion ENVELOPE (name adl mailbox host) -> "Nombre <correo>" o correo. */
function imap_direccion(array $addr): string
{
    $nombre  = imap_decodificar_cabecera(imap_texto($addr[0] ?? null));
    $mailbox = imap_texto($addr[2] ?? null);
    $host    = imap_texto($addr[3] ?? null);

    if ($mailbox === '' || $host === '') {
        return $nombre !== '' ? $nombre : '(sin datos)';
    }

    $correo = $mailbox . '@' . $host;

    return ($nombre !== '' && strcasecmp($nombre, $correo) !== 0) ? "$nombre <$correo>" : $correo;
}

/** Decodifica palabras RFC 2047 (=?UTF-8?B?...?=) y normaliza a UTF-8. */
function imap_decodificar_cabecera(string $s): string
{
    $dec = @mb_decode_mimeheader($s);
    if (is_string($dec) && trim($dec) !== '') {
        $s = $dec;
    }
    if (!mb_check_encoding($s, 'UTF-8')) {
        $conv = @mb_convert_encoding($s, 'UTF-8', 'ISO-8859-1');
        if (is_string($conv)) {
            $s = $conv;
        }
    }

    return trim($s);
}

/** Snippet aproximado desde un trozo del cuerpo: sin MIME, ni HTML, ni saltos. */
function yahoo_snippet(string $trozo): string
{
    // BODY[TEXT] de un multipart incluye cabeceras de las partes: se saltan
    // si el trozo empieza por boundary o cabecera Content-*.
    if (preg_match('/^(--|Content-[A-Za-z-]+:)/', $trozo) === 1) {
        $pos = strpos($trozo, "\r\n\r\n");
        if ($pos !== false && $pos < 512) {
            $trozo = substr($trozo, $pos + 4);
        }
    }

    $texto = trim((string) preg_replace('/\s+/u', ' ', strip_tags($trozo)));

    return mb_substr($texto, 0, 120);
}

// --- Parser MIME (para el cuerpo completo de un mensaje) ---

/**
 * Parsea un mensaje MIME crudo (BODY[] de IMAP) y devuelve
 * ['headers' => [], 'html' => ?string, 'text' => ?string] con el contenido
 * de la parte textual decodificado (base64/quoted-printable) y en UTF-8.
 */
function mime_parsear(string $raw, int $profundidad = 0): array
{
    $resultado = ['headers' => [], 'html' => null, 'text' => null];
    if ($profundidad > 5) {
        return $resultado;
    }

    $sep    = strpos($raw, "\r\n\r\n");
    $cabRaw = $sep === false ? $raw : substr($raw, 0, $sep);
    $cuerpo = $sep === false ? '' : substr($raw, $sep + 4);

    // Desdoblar cabeceras multilinea (continuacion con espacio/tabulador)
    $cab = (string) preg_replace("/\r\n[ \t]+/", ' ', $cabRaw);
    $headers = [];
    foreach (explode("\r\n", $cab) as $linea) {
        $pos = strpos($linea, ':');
        if ($pos !== false) {
            $headers[strtolower(trim(substr($linea, 0, $pos)))] = trim(substr($linea, $pos + 1));
        }
    }
    $resultado['headers'] = $headers;

    $contentType = $headers['content-type'] ?? 'text/plain; charset=utf-8';
    $esMultipart = str_starts_with(strtolower($contentType), 'multipart');
    $boundary = preg_match('/boundary="?([^";]+)"?/i', $contentType, $m) === 1 ? $m[1] : null;

    if ($esMultipart && $boundary !== null) {
        foreach (mime_partes($cuerpo, $boundary) as $parte) {
            $sub = mime_parsear($parte, $profundidad + 1);
            if ($sub['html'] !== null && $resultado['html'] === null) {
                $resultado['html'] = $sub['html'];
            }
            if ($sub['text'] !== null && $resultado['text'] === null) {
                $resultado['text'] = $sub['text'];
            }
        }

        return $resultado;
    }

    // Parte simple: decodificar transfer-encoding y charset
    $cte = strtolower($headers['content-transfer-encoding'] ?? '7bit');
    $datos = $cuerpo;
    if ($cte === 'base64') {
        $datos = base64_decode((string) preg_replace('/\s+/', '', $cuerpo)) ?: '';
    } elseif ($cte === 'quoted-printable') {
        $datos = quoted_printable_decode($cuerpo);
    }

    $charset = 'UTF-8';
    if (preg_match('/charset="?([A-Za-z0-9_-]+)"?/i', $contentType, $m) === 1) {
        $charset = $m[1];
    }
    if (!mb_check_encoding($datos, 'UTF-8')) {
        $conv = @mb_convert_encoding($datos, 'UTF-8', $charset);
        if (is_string($conv)) {
            $datos = $conv;
        }
    }

    $tipo = strtolower(trim((string) (preg_split('/[;\s]/', $contentType)[0] ?? 'text/plain')));
    if ($tipo === 'text/html') {
        $resultado['html'] = $datos;
    } elseif ($tipo === 'text' || $tipo === 'text/plain' || $tipo === '') {
        $resultado['text'] = $datos;
    }
    // Otras partes (imagenes inline, adjuntos binarios...) se ignoran

    return $resultado;
}

/** Divide el cuerpo de un multipart en sus partes crudas (cabeceras+contenido). */
function mime_partes(string $cuerpo, string $boundary): array
{
    $partes = [];
    foreach (explode('--' . $boundary, $cuerpo) as $trozo) {
        $trozo = ltrim($trozo, "\r\n");
        if ($trozo === '' || $trozo[0] === '-') {
            continue; // cierre del boundary ("--")
        }
        $partes[] = $trozo;
    }

    return $partes;
}

<?php
// Carga las variables de .env (formato KEY=VALUE) sin dependencias externas.
// Si existe .alf/.env.local (solo desarrollo local, NUNCA se sube por FTP),
// sus valores sobreescriben a los de .env.

function env(string $clave, ?string $defecto = null): ?string
{
    static $vars = null;

    if ($vars === null) {
        $vars = [];
        // .alf/.env.local (si existe) pisa los valores de .env
        foreach ([__DIR__ . '/../.env', __DIR__ . '/../.env.local', __DIR__ . '/../.alf/.env.local'] as $ruta) {
            cargar_env_file($ruta, $vars);
        }
    }

    return $vars[$clave] ?? $defecto;
}

/** Igual que env() pero lanza excepcion si la variable falta (config rota). */
function env_required(string $clave): string
{
    $valor = env($clave);
    if ($valor === null || $valor === '') {
        throw new RuntimeException("Falta la variable $clave en .env");
    }

    return $valor;
}

/** Parsea un fichero KEY=VALUE (lineas # son comentarios, comillas opcionales). */
function cargar_env_file(string $ruta, array &$vars): void
{
    if (!is_readable($ruta)) {
        return;
    }

    $lineas = file($ruta, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [];
    foreach ($lineas as $linea) {
        $linea = trim($linea);
        if ($linea === '' || $linea[0] === '#' || !str_contains($linea, '=')) {
            continue;
        }
        [$nombre, $valor] = explode('=', $linea, 2);
        $valor = trim($valor);
        // Quita las comillas envolventes, si las hay.
        if (strlen($valor) >= 2 && ($valor[0] === '"' || $valor[0] === "'") && $valor[-1] === $valor[0]) {
            $valor = substr($valor, 1, -1);
        }
        $vars[trim($nombre)] = $valor;
    }
}

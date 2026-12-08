# Multipass

Multipass es una aplicación web privada para consultar y gestionar los correos
no leídos de Gmail y Yahoo desde una interfaz sencilla.

## Funcionalidades

- Conexión de hasta dos cuentas de Gmail mediante OAuth 2.0.
- Acceso a hasta dos cuentas de Yahoo mediante IMAP y contraseñas de aplicación.
- Bandejas independientes para Gmail y Yahoo, con los mensajes de sus cuentas
  agrupados por slot.
- Lectura de mensajes, marcado como leído o no leído y traslado a la papelera.
- Acceso protegido por una contraseña de administrador.

## Tecnologías

- PHP 8.2 sin framework ni dependencias de Composer.
- HTML, CSS y JavaScript para las interfaces.
- MySQL/MariaDB para los dispositivos y las cuentas de Gmail conectadas.
- API de Gmail y protocolo IMAP de Yahoo para consultar los mensajes.

La aplicación utiliza un front controller (`index.php`) y dos páginas:
`index.html` para Gmail y `yahoo.html` para Yahoo. Los correos se muestran dentro
de un `iframe` con sandbox.

## Configuración

La configuración y las credenciales se proporcionan mediante variables de
entorno en un fichero `.env` local. Ese fichero no forma parte del repositorio.
La carpeta `.alf/` contiene datos auxiliares locales y tampoco debe publicarse.

Se necesita PHP con soporte para cURL, OpenSSL, sesiones y PDO MySQL, además de
una base de datos MySQL o MariaDB. Para Gmail hacen falta credenciales OAuth de
Google; para Yahoo, contraseñas de aplicación con acceso IMAP habilitado.

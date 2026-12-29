# language: es
Característica: Autorización y control de acceso basado en roles (RBAC)
  Como sistema de seguridad de la API
  Quiero validar la integridad de los tokens JWT y los roles de usuario
  Para proteger los endpoints restringidos como /api/risks

  Antecedentes:
    Dado que existen los usuarios registrados:
      | username | password        | rol    |
      | admin    | AdminClave123!  | ADMIN  |
      | cliente  | ClientClave123! | CLIENTE |

  Escenario: Sin token
    Cuando se realiza una petición GET a "/api/risks" sin cabecera de autorización
    Entonces la respuesta tiene código de estado 401
    Y el mensaje de error de la respuesta es "No autenticado"

  Escenario: Token inválido (basura)
    Cuando se realiza una petición GET a "/api/risks" con el token "esto.no.es.un.token.valido"
    Entonces la respuesta tiene código de estado 401
    Y el mensaje de error de la respuesta es "No autenticado"

  Escenario: Token con el rol alterado
    Dado que el usuario "cliente" ha iniciado sesión y obtenido un token válido
    Cuando se manipula el payload del token cambiando el rol a "ADMIN" sin volver a firmarlo
    Y se realiza una petición GET a "/api/risks" con el token manipulado
    Entonces la respuesta tiene código de estado 401
    Y el mensaje de error de la respuesta es "No autenticado"

  Escenario: Token caducado
    Dado que se genera un token JWT caducado para el usuario "admin"
    Cuando se realiza una petición GET a "/api/risks" con ese token
    Entonces la respuesta tiene código de estado 401
    Y el mensaje de error de la respuesta es "No autenticado"

  Escenario: Token firmado con otra clave
    Dado que se genera un token JWT para el usuario "admin" firmado con una clave secreta distinta
    Cuando se realiza una petición GET a "/api/risks" con ese token
    Entonces la respuesta tiene código de estado 401
    Y el mensaje de error de la respuesta es "No autenticado"

  Escenario: Rol insuficiente - cliente pide /api/risks
    Dado que el usuario "cliente" ha iniciado sesión y obtenido un token válido
    Cuando se realiza una petición GET a "/api/risks" con ese token
    Entonces la respuesta tiene código de estado 403
    Y el mensaje de error de la respuesta es "Acceso denegado"

  Escenario: Admin pide /api/risks
    Dado que el usuario "admin" ha iniciado sesión y obtenido un token válido
    Cuando se realiza una petición GET a "/api/risks" con ese token
    Entonces la respuesta tiene código de estado 200

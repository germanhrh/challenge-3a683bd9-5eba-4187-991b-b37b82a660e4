# language: es
Característica: Autenticación y gestión segura de contraseñas
  Como sistema de control de acceso
  Quiero autenticar usuarios mediante JWT y almacenar contraseñas cifradas con bcrypt
  Para proteger el acceso a los recursos de la API

  Antecedentes:
    Dado que existe un usuario registrado con nombre "ana" y contraseña "ClaveSegura123!"

  Escenario: Login correcto
    Cuando el usuario envía una petición de login con usuario "ana" y contraseña "ClaveSegura123!"
    Entonces la respuesta tiene código de estado 200
    Y el cuerpo contiene un token de tipo "Bearer" con 3 partes separadas por puntos

  Escenario: Contraseña incorrecta
    Cuando el usuario envía una petición de login con usuario "ana" y contraseña "ClaveEquivocada!"
    Entonces la respuesta tiene código de estado 401
    Y el mensaje de error de la respuesta es "Credenciales inválidas"

  Escenario: Usuario inexistente
    Cuando el usuario envía una petición de login con usuario "usuario_fantasma" y contraseña "ClaveSegura123!"
    Entonces la respuesta tiene código de estado 401
    Y el mensaje de error de la respuesta es "Credenciales inválidas"

  Escenario: Campos vacíos
    Cuando el usuario envía una petición de login con usuario "" y contraseña ""
    Entonces la respuesta tiene código de estado 400

  Escenario: La contraseña se guarda con hash
    Cuando se consulta el registro almacenado del usuario "ana"
    Entonces la contraseña almacenada es distinta de "ClaveSegura123!"
    Y la contraseña almacenada comienza con "$2"

  Escenario: Contraseña débil al registrar
    Cuando se intenta registrar un usuario "carlos" con contraseña débil "123"
    Entonces el registro es rechazado por contraseña débil

# language: es
Característica: Protección contra inyección SQL en la consulta de riesgos
  Como sistema de gestión de riesgos
  Quiero asegurar que las consultas por componente usen parámetros seguros
  Para evitar que entradas maliciosas expongan todos los registros de la base de datos

  Antecedentes:
    Dado que existen riesgos registrados para los siguientes componentes:
      | componente     | descripcion                         |
      | autenticacion  | Fallo en expiración de sesión       |
      | pagos          | Tiempo de espera agotado en pasarela |

  Escenario: Filtro con ' OR '1'='1
    Cuando se buscan riesgos filtrando por el componente "' OR '1'='1"
    Entonces la consulta devuelve 0 resultados

  Escenario: Filtro legítimo
    Cuando se buscan riesgos filtrando por el componente "pagos"
    Entonces la consulta devuelve 1 resultado
    Y todos los riesgos devueltos pertenecen al componente "pagos"

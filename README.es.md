# NetScaler Check, una creación original de OVIA

## OVIA Inc Studio Lab

OVIA es un estudio y un laboratorio que diseña, construye y opera tecnología para cualquiera, en cualquier dominio: sistemas que responden, aprenden, crean, sumergen, aseguran y perduran, todo ello gestionado de principio a fin.

Este repositorio contiene el verificador de exposición de NetScaler para el boletín Citrix CTX697305, construido por OVIA a partir de la vigilancia de CVE: la falla principal muerde por la configuración, no solo por la compilación, así que el verificador toma la compilación y el conjunto de funciones configuradas de un inventario suministrado por el operador y nunca sondea un aparato.

Este verificador es la puerta de entrada gratuita. La cobertura con licencia para infraestructuras, con compilaciones actualizadas y clasificación en toda una infraestructura, es la capa de pago que se encuentra detrás.

## Historia

El boletín Citrix CTX697305 se divulgó el 13 de noviembre de 2026, encabezado por CVE-2026-107412 con CVSS 4.0 9.5, desbordamientos de memoria no autenticados donde el aparato funciona como puerta de enlace o servidor virtual AAA, con CVE-2026-107415 en 9.3 detrás de una acción Email OTP. La vigilancia nocturna de CVE hizo aflorar la pareja el 12 de diciembre de 2026 y el verificador se construyó el 15 de diciembre de 2026: ni la falla principal ni su pareja figuran en el catálogo CISA KEV y no hay prueba de concepto pública en el registro, así que el registro responde a la exposición desde los hechos de compilación y configuración que suministra el operador. UNKNOWN nunca cuenta como un aprobado.

# Verificación de exposición de NetScaler: CTX697305

Copyright (c) 2026 OVIA. Todos los derechos reservados.
Desarrollado y propiedad de OVIA. OVIA conserva todos los derechos de licencia.

Un verificador del lado del inventario, consciente de la configuración, para el boletín Citrix NetScaler CTX697305. La falla principal muerde por la configuración, no solo por la compilación, así que el verificador toma la compilación y el conjunto de funciones configuradas de un inventario suministrado por el operador y nunca sondea un aparato.

## Ejecución

```
python3 netscaler_check.py --inventory appliances.json
python3 netscaler_check.py --inventory appliances.csv --json
```

Códigos de salida: 1 cuando algún veredicto de aparato es EXPOSED, 0 en caso contrario, 2 en errores de uso o de lectura.

## El boletín

- **CVE-2026-107412: CVSS 4.0 9.5 (NetScaler CNA).** Desbordamientos de memoria múltiples, no autenticados, cuando el aparato funciona como puerta de enlace (SSL VPN, ICA Proxy, CVPN, RDP Proxy) o servidor virtual AAA. Corregido en 14.1-73.57 y 13.1-64.39.
- **CVE-2026-107415: CVSS 4.0 9.3.** Mismas compilaciones; requiere una acción Email OTP en la configuración.
- **Grupo, CVSS 8.7 cada uno, según la función:** CVE-2026-107411 (RTSP ALG), CVE-2026-107413 (acción SAML), CVE-2026-107414 (acción WebAuth), CVE-2026-111340 (KBA).

Divulgado el 13 de noviembre de 2026. Ni la falla principal ni su pareja figuran en el catálogo CISA KEV y no hay prueba de concepto pública en el registro; el EPSS se sitúa cerca del 0,31 % y el 0,33 %. No se afirma explotación alguna.

## Veredictos

**EXPOSED** (compilación vulnerable con configuración de puerta de enlace/AAA, o una acción Email OTP), **AT RISK** (compilación vulnerable, ruta de exposición no configurada, o una función del grupo activada), **PATCHED** (compilación en el nivel corregido o más allá), **UNKNOWN** (compilación en una rama fuera de las líneas del boletín, o campos de configuración no registrados, nunca un aprobado).

## Límites

Los veredictos cubren los aparatos y campos suministrados. Las ramas distintas de 14.1 y 13.1 devuelven UNKNOWN porque las líneas del boletín verificadas para esta verificación cubren esas dos ramas; un veredicto en otra rama espera la línea de compilación corregida propia del boletín para esa rama.

## Licencia

Licencia: gratuito para ejecutar y leer. Cualquiera puede descargar, ejecutar y leer esta herramienta, incluso dentro de una empresa, sin coste alguno. La redistribución, la reventa, el alojamiento como servicio y la integración en un producto de pago requieren una licencia escrita de OVIA. La cobertura de parque bajo licencia, las versiones actualizadas y la clasificación en todo un parque son de pago. Copyright OVIA. Todos los demás derechos reservados.

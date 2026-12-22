<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/logo.svg">
  <img src="assets/logo-dark.svg" alt="XMATR GPU Sharing" width="380">
</picture>

<br><br>

**Una red de computación GPU abierta y distribuida.**

Convierte GPUs dispersas en una red a la que realmente puedes enviar trabajo:
plantillas de tarea firmadas, ejecución aislada y resultados verificables.

[![CI](https://github.com/waingspace/XMATR-GPU-Sharing/actions/workflows/ci.yml/badge.svg)](https://github.com/waingspace/XMATR-GPU-Sharing/actions/workflows/ci.yml)
![Rust](https://img.shields.io/badge/Rust-stable-orange?logo=rust)
![Status](https://img.shields.io/badge/status-P0%20walking%20skeleton-8dc21f)
![Node channel](https://img.shields.io/badge/node%20channel-mTLS-2f81f7)

<br>

[English](README.md) · [简体中文](README.zh-CN.md) · [日本語](README.ja.md) · [Español](README.es.md)

</div>

---

## ¿Qué es XMATR?

XMATR es una red de computación GPU abierta y distribuida. En lugar de alquilar
un clúster completo, conectas las GPUs inactivas de varias máquinas en una sola
cola y envías trabajos por lotes. La red ejecuta plantillas de tarea firmadas en
entornos aislados y registra los resultados para que el trabajo útil pueda
verificarse después.

Este repositorio es la **casa pública** del proyecto. Contiene únicamente los
artefactos que los adoptantes externos pueden usar directamente: el plano de
control, el cliente de nodo, los SDK de plantillas de tarea, las
especificaciones de protocolo, los ejemplos y la documentación pública.

> Las secciones siguientes describen la forma objetivo de estos artefactos.
> Consulta [Estado](#estado) para ver lo que ya está publicado.

## Qué lo hace diferente

<table>
  <tr>
    <td align="center" width="33%"><br>🌐<br><br><b>Abierto por diseño</b><br><br>Construido con artefactos públicos — plano de control, cliente de nodo, SDKs y especificaciones de protocolo — que cualquiera puede inspeccionar, compilar y ejecutar.<br><br></td>
    <td align="center" width="33%"><br>🧩<br><br><b>Plantillas de tarea firmadas</b><br><br>Envías plantillas fijas y firmadas en lugar de contenedores arbitrarios. El trabajo que acepta la red sigue siendo explícito y revisable.<br><br></td>
    <td align="center" width="33%"><br>🔐<br><br><b>Nodos con autenticación mutua</b><br><br>Los nodos se unen por un canal mTLS, con huellas de hardware y límites de recursos basados en leases en el registro.<br><br></td>
  </tr>
  <tr>
    <td align="center" width="33%"><br>⚙️<br><br><b>Un planificador real</b><br><br>Dispatch basado en leases, timeouts y reintentos idempotentes mantienen la cola de trabajos por lotes en marcha entre máquinas heterogéneas.<br><br></td>
    <td align="center" width="33%"><br>📦<br><br><b>Ejecución aislada</b><br><br>Cada tarea tiene su propio sandbox con mínimo privilegio y entradas y salidas firmadas, para que el nodo nunca tenga que confiar en la carga.<br><br></td>
    <td align="center" width="33%"><br>🧾<br><br><b>Resultados verificables</b><br><br>Un registro de auditoría de solo adición permite comprobar qué se ejecutó, dónde y qué devolvió.<br><br></td>
  </tr>
</table>

## Cómo funciona

<div align="center">

| ① Enviar | ② Planificar | ③ Ejecutar | ④ Verificar | ⑤ Registrar |
| :---: | :---: | :---: | :---: | :---: |
| Plantilla firmada | Cola + dispatch por lease | Ejecución aislada en un nodo | Comprobación del resultado | Registro de auditoría |

</div>

1. **Enviar** una plantilla de tarea firmada mediante la Task API.
2. **Planificar**: la cola cede la tarea mediante un lease a un nodo registrado adecuado.
3. **Ejecutar** dentro de un sandbox por tarea sobre el canal mTLS del nodo.
4. **Verificar** el resultado devuelto frente a lo esperado por la plantilla.
5. **Registrar** el desenlace en el registro de auditoría.

## Qué hay en este repositorio

| Ruta | Contenido |
| :--- | :--- |
| `xmatr-control-plane/` | Plano de control en Rust — Task API, planificador, canal mTLS del nodo |
| `assets/` | Identidad de marca: `logo.svg`, `logo-dark.svg`, `icon.svg` |
| `.github/workflows/` | CI — fmt, clippy, build, test |
| `rust-toolchain.toml` | Toolchain estable de Rust fijada |

El cliente de nodo, los SDK de plantillas de tarea, las especificaciones de
protocolo, los ejemplos y la documentación pública se publicarán aquí a medida
que estén listos.

## Inicio rápido

Requiere un toolchain estable de Rust reciente (ver `rust-toolchain.toml`).

```sh
git clone https://github.com/waingspace/XMATR-GPU-Sharing.git
cd XMATR-GPU-Sharing
cargo build
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

### Ejecutar el plano de control en local

El plano de control necesita PostgreSQL y Redis. Se incluye un archivo compose
para facilitar el desarrollo local:

```sh
docker compose up -d postgres redis
./scripts/gen_certs.sh
cargo run -p xmatr-control-plane
```

Después:

```sh
curl -s http://127.0.0.1:8090/health
```

La configuración se lee de variables de entorno (ver `xmatr-control-plane/.env.example`).

## Estado

**P0 walking skeleton** inicial. El repositorio público se está poblando artefacto
a artefacto; el rastreador de issues recoge los paquetes de trabajo actuales.
Mientras se valida el primer recorrido de extremo a extremo, espera APIs pequeñas
y cambios frecuentes.

## Contribuir

Es un proyecto en fase temprana y nos encanta recibir ideas.

- 🐛 **¿Encontraste un error?** [Abre un issue](https://github.com/waingspace/XMATR-GPU-Sharing/issues).
- 💡 **¿Tienes una idea?** Inicia una [discusión](https://github.com/waingspace/XMATR-GPU-Sharing/discussions).
- 🔧 **¿Quieres construir?** Haz un fork, mantén limpios `cargo fmt` / `cargo clippy` y envía un PR.

Por favor, no publiques propuestas, planes ni decisiones internas de diseño en
este repositorio público: está reservado para artefactos que los adoptantes
pueden usar directamente.

---

<div align="center">

<img src="assets/icon.svg" alt="XMATR" width="32">

<sub>Hecho para una red de computación abierta. · XMATR GPU Sharing</sub>

</div>

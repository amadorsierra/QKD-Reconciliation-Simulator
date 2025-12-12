# QKD Simulación & Corrección de Errores

Este repositorio contiene una simulación completa en Python de sistemas de Distribución Cuántica de Claves (**QKD**). El proyecto modela todo el proceso: desde la transmisión cuántica y el filtrado (sifting), pasando por la estimación de errores (QBER) y la intervención de un espía (Eve), hasta el post-procesado clásico mediante corrección de errores y amplificación de privacidad.

**Autor:** Amador Sierra González

## Table of Contents
- [Introducción](#introducción)
- [Características](#características)
- [Requisitos](#requisitos)
- [Ejecución](#ejecución)
- [Contribución](#contribución)
- [Licencia](#licencia)

## Introducción
El objetivo de este proyecto es simular el flujo de trabajo real de un sistema de criptografía cuántica. Permite estudiar cómo afectan las interferencias de un espía (Eve) a la tasa de error (QBER) y verificar la eficacia de distintos algoritmos clásicos para corregir dichos errores y destilar una clave secreta final segura.

El sistema se compone de módulos independientes para los participantes (`participants.py`), los protocolos de corrección (`cascade.py`, `winnow.py`) y la gestión principal de la simulación (`qkd.py`).

## Características
* **Protocolos Cuánticos:** Soporte para **BB84** y **B92**.
* **Simulación de Ataques:** Agente "Eve" configurable (ataque *Intercept-Resend*).
* **Corrección de Errores:**
    * **Cascade:** Protocolo interactivo con búsqueda binaria y barajado.
    * **Winnow:** Protocolo basado en códigos de Hamming y síndromes.
* **Post-Procesado:** Amplificación de privacidad (SHA-256) y cálculo de entropía.
* **Análisis:** Visualización de gráficas (QBER/Entropía) y comparación de rendimiento.


## Requisitos
El código requiere **Python 3**. Instala las dependencias necesarias:

```bash
pip install numpy matplotlib
```

## Ejecución
El punto de entrada principal es el script `qkd.py`. Puedes ejecutarlo directamente desde la terminal. Además incluye múltiples parámetros para personalizar la simulación, permitiendo ajustar el número de qubits y el nivel de ruido (ataque de Eve), elegir entre diferentes protocolos (BB84/B92, Cascade/Winnow) y activar herramientas de visualización o estadísticas detalladas.

## Contribución
Las contribuciones son bienvenidas. Si deseas mejorar la simulación o añadir nuevos protocolos:

1. Haz un Fork del repositorio.

2. Crea una rama para tu funcionalidad (git checkout -b feature/NuevaFuncionalidad).

3. Realiza tus cambios y haz Commit (git commit -m 'Añadir nueva funcionalidad').

4. Haz Push a la rama (git push origin feature/NuevaFuncionalidad).

5. Abre un Pull Request.

## Licencia
Este proyecto está licenciado bajo la Licencia MIT; consulte el archivo LICENSE para obtener más detalles.
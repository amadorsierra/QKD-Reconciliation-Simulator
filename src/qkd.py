# Author: Amador Sierra González

import argparse
import numpy as np
import matplotlib.pyplot as plt
import hashlib
import math
import os
import sys


try:
    from participants import Alice, Bob
    from cascade import CascadeManager
    from winnow import WinnowManager
except ImportError:
    print(
        "Error: No se pudieron encontrar los archivos 'participants.py', 'cascade.py' o 'winnow.py'."
    )
    print("Asegúrate de que los archivos están en la misma carpeta.")
    exit()


# --- CLASE PARA SUPRIMIR PRINTS ---
class SuppressPrints:
    def __enter__(self):
        self._original_stdout = sys.stdout
        sys.stdout = open(os.devnull, "w")

    def __exit__(self, exc_type, exc_val, exc_tb):
        sys.stdout.close()
        sys.stdout = self._original_stdout


def privacy_amplification(raw_key: str, final_length: int) -> str:
    """Reduce la clave con SHA-256 a 'final_length' bits"""
    if final_length <= 0:
        return ""
    key_bytes = raw_key.encode()
    output = b""
    counter = 0
    while len(output) * 8 < final_length:
        h = hashlib.sha256(key_bytes + counter.to_bytes(4, "big")).digest()
        output += h
        counter += 1
    bits = "".join(f"{byte:08b}" for byte in output)
    return bits[:final_length]


def H2(p):
    p = np.clip(p, 1e-12, 1 - 1e-12)
    return -p * np.log2(p) - (1 - p) * np.log2(1 - p)


def plot_qber_and_entropy_graphs(
    block_qbers, block_entropies, R_block, usable_mask, title_suffix
):
    """
    Genera y muestra una figura con dos subgráficos.
    """

    # --- Calcular estadísticas ---
    num_blocks = len(block_qbers)
    if num_blocks == 0:
        print(f"[Plot] No hay bloques para graficar para '{title_suffix}'.")
        return

    mean_qber = np.mean(block_qbers)
    std_qber = np.std(block_qbers)
    threshold_low = mean_qber - 2 * std_qber
    threshold_high = mean_qber + 2 * std_qber

    qbers_array = np.array(block_qbers)
    suspect_blocks = np.where(
        (qbers_array < threshold_low) | (qbers_array > threshold_high)
    )[0]

    # --- Crear la Figura ---
    plt.figure(figsize=(12, 5))

    # --- QBER Plot (Subplot 1) ---
    plt.subplot(1, 2, 1)
    plt.plot(qbers_array, marker="o", label="Block QBER")
    plt.axhline(mean_qber, color="r", linestyle="--", label="Mean QBER")
    x = np.arange(num_blocks)
    y_low = np.full(num_blocks, threshold_low)
    y_high = np.full(num_blocks, threshold_high)
    plt.fill_between(x, y_low, y_high, color="gray", alpha=0.2, label="±2σ range")
    for idx in suspect_blocks:
        plt.plot(idx, block_qbers[idx], "ro")
    plt.title(f"Block-wise QBER {title_suffix}")
    plt.xlabel("Block Index")
    plt.ylabel("QBER")
    plt.legend(loc="lower left")
    plt.grid(True)
    if mean_qber == 0:
        plt.ylim(-0.05, 0.5)

    # --- Entropy & Rate Plot (Subplot 2) ---
    plt.subplot(1, 2, 2)
    plt.plot(block_entropies, marker="s", color="orange", label="Block Entropy")
    plt.plot(R_block, linestyle=":", marker="x", label="Block R (used model)")
    for idx in range(num_blocks):
        if not usable_mask[idx]:
            plt.axvspan(idx - 0.4, idx + 0.4, color="red", alpha=0.08)
    plt.title(f"Shannon Entropy & Rate {title_suffix}")
    plt.xlabel("Block Index")
    plt.ylabel("Entropy (bits) / Rate")
    plt.ylim(-0.05, 1.05)
    plt.grid(True)
    plt.legend(loc="lower left")

    # --- Mostrar la Gráfica ---
    plt.tight_layout()
    plt.show()
    print(f"[Plot] Mostrando gráfica {title_suffix}...")


# -----------------------------------------------------------------
# --- INICIO: FUNCIÓN DE SIMULACIÓN ÚNICA ---
# -----------------------------------------------------------------
def run_simulation_complete(
    N,
    alpha,
    block_size,
    num_passes,
    f_ec,
    use_model,
    show_plots,
    show_stats,
    show_passes,
    qkd_protocol="bb84",
):
    """
    Ejecuta la simulación BB84 o B92 + Corrección de Errores completa,
    siguiendo los pasos lógicos del protocolo correspondiente.
    """

    # --- Simulación Cuántica y Sifting ---

    if qkd_protocol == "bb84":
        if show_stats:
            print(f"[Simulación] Usando protocolo BB84 (N={N}, alpha={alpha})...")
        # --- Preparación y envío de qubits (Alice)
        # --- Medición de qubits (Bob)
        alice_bits = np.random.randint(0, 2, N)
        alice_bases = np.random.choice(["+", "x"], N)
        eve_intercepts = np.random.rand(N) < alpha
        eve_bases = np.random.choice(["+", "x"], N)
        eve_bits = np.copy(alice_bits)
        for i in range(N):
            if eve_intercepts[i]:
                if eve_bases[i] != alice_bases[i]:
                    eve_bits[i] = np.random.randint(0, 2)
        sent_bits = np.where(eve_intercepts, eve_bits, alice_bits)
        bob_bases = np.random.choice(["+", "x"], N)
        bob_bits = np.copy(sent_bits)
        for i in range(N):
            used_basis = eve_bases[i] if eve_intercepts[i] else alice_bases[i]
            if bob_bases[i] != used_basis:
                bob_bits[i] = np.random.randint(0, 2)

        # --- Comunicación clásica y descarte (Sifting)
        matching = np.where(alice_bases == bob_bases)[0]
        alice_sifted = alice_bits[matching]
        bob_sifted_raw = bob_bits[matching]
        n_sifted = len(alice_sifted)

    elif qkd_protocol == "b92":
        if show_stats:
            print(f"[Simulación] Usando protocolo B92 (N={N}, alpha={alpha})...")

        # Alice prepara bits (0 -> base '+', 1 -> base 'x')
        alice_bits = np.random.randint(0, 2, N)

        # Bob prepara bases de medición
        bob_bases = np.random.choice(["+", "x"], N)

        # Preparación de Eve (Intercept-Resend)
        eve_intercepts = np.random.rand(N) < alpha
        eve_bases = np.random.choice(["+", "x"], N)

        alice_sifted_list = []
        bob_sifted_list = []

        for i in range(N):
            actual_bit_sent = alice_bits[i]

            # --- INTERVENCIÓN DE EVE ---
            if eve_intercepts[i]:
                eve_base = eve_bases[i]
                eve_detected_bit = -1  # -1 indica resultado "Inconcluso"

                # Eve intenta medir usando la misma física que Bob
                # Intenta detectar 0 (mide en 'x')
                if eve_base == "x" and actual_bit_sent == 0:
                    if np.random.rand() < 0.5:
                        eve_detected_bit = 0
                # Intenta detectar 1 (mide en '+')
                elif eve_base == "+" and actual_bit_sent == 1:
                    if np.random.rand() < 0.5:
                        eve_detected_bit = 1

                # Eve decide qué reenviar a Bob
                if eve_detected_bit != -1:
                    # Si detectó algo claro, reenvía ese estado
                    photon_arriving_at_bob = eve_detected_bit
                else:
                    # Si no detectó nada, debe inventarse un bit para no cortar la línea.
                    # Envía ruido aleatorio (0 o 1). Esto es lo que causa el error en Bob.
                    photon_arriving_at_bob = np.random.randint(0, 2)
            else:
                # Si Eve no interviene, el fotón llega intacto
                photon_arriving_at_bob = actual_bit_sent

            # --- MEDICIÓN DE BOB (Sifting) ---
            bob_base = bob_bases[i]

            # Caso 1: Bob busca 0 (mide en 'x')
            if bob_base == "x" and photon_arriving_at_bob == 0:
                if np.random.rand() < 0.5:
                    alice_sifted_list.append(
                        alice_bits[i]
                    )  # Guarda el bit ORIGINAL de Alice
                    bob_sifted_list.append(
                        0
                        # Guarda lo que midió Bob (puede ser falso por culpa de Eve)
                    )

            # Caso 2: Bob busca 1 (mide en '+')
            elif bob_base == "+" and photon_arriving_at_bob == 1:
                if np.random.rand() < 0.5:
                    alice_sifted_list.append(
                        alice_bits[i]
                    )  # Guarda el bit ORIGINAL de Alice
                    bob_sifted_list.append(1)  # Guarda lo que midió Bob

        alice_sifted = np.array(alice_sifted_list)
        bob_sifted_raw = np.array(bob_sifted_list)
        n_sifted = len(alice_sifted)

    else:
        raise ValueError(f"Protocolo QKD '{qkd_protocol}' no reconocido.")

    if n_sifted < block_size:
        if show_stats:
            print(
                f"Error: La clave filtrada ({n_sifted} bits) es más corta que el tamaño de bloque ({block_size})."
            )
            print("Prueba a aumentar N o reducir alpha.")
        return (None, None, None, None)
    if show_stats:
        print(f"\n[Sifting] Clave filtrada generada (Raw Key): {n_sifted} bits.")

    # --- Estimación de errores (QBER) ---
    # Calculamos el QBER global ANTES de la corrección
    global_qber_raw = np.mean(alice_sifted != bob_sifted_raw)
    # Evitamos la pérdida de bits por redondeo definiendo los
    # valores teóricos de los atributos cuando QBER = 0
    if global_qber_raw == 0:
        H_global = 0.0
        # Al forzar 1.0, garantizamos no perder bits por decimales flotantes
        R_global_sp = 1.0
        R_global_prac = 1.0
        R_global = 1.0
    else:
        H_global = H2(global_qber_raw)
        # Calculamos la tasa de clave teórica (R)
        R_global_sp = max(0.0, 1 - 2 * H_global)
        R_global_prac = max(0.0, 1 - (f_ec + 1.0) * H_global)
        R_global = R_global_sp if use_model == "sp" else R_global_prac

    # Condición 1: ¿Es el canal seguro? (Si R=0, Eve sabe demasiado)
    if qkd_protocol == "b92":
        channel_secure = global_qber_raw <= 0.048
    elif qkd_protocol == "bb84":
        channel_secure = R_global > 0

    if show_stats:
        print(f"\n--- Estimación de Errores ---")
        print(f"[GLOBAL] QBER (pre-corrección): {global_qber_raw:.2%}")
        print(
            f"[GLOBAL] Entropy={H_global:.4f}  R_sp={R_global_sp:.4f}  R_prac={R_global_prac:.4f}  R_usado={R_global:.4f}"
        )

        if qkd_protocol == "b92":
            if not channel_secure:
                print(
                    "❌ [Verificación] FALLO. Canal inseguro QBER > 4.8%. El protocolo debería abortar."
                )
            else:
                print("✅ [Verificación] Canal seguro.")

        elif qkd_protocol == "bb84":
            if not channel_secure:
                print(
                    "❌ [Verificación] FALLO. Canal inseguro (R=0). El protocolo debería abortar."
                )
            else:
                print("✅ [Verificación] Canal seguro (R>0).")

    # --- Corrección de errores ---
    if show_stats:
        print(f"\n--- Corrección de Errores ---")

    # Inicializamos variables por defecto (por si saltamos la corrección)
    bob_sifted_corrected = bob_sifted_raw
    bits_revelados = 0
    correction_success = global_qber_raw == 0.0  # Si era 0, ya es exitoso

    if channel_secure and global_qber_raw > 0:
        alice_entity = Alice(alice_sifted)
        bob_entity = Bob(bob_sifted_raw)

        corrector = None
        if args.protocol == "cascade":
            if show_stats:
                print("[Corrección] Iniciando CascadeManager...")
            corrector = CascadeManager(alice_entity, bob_entity)
            run_output = (
                show_passes,
                corrector.run_cascade,
                {"num_passes": num_passes, "initial_block_size": block_size},
            )

        elif args.protocol == "winnow":
            if show_stats:
                print("[Corrección] Iniciando WinnowManager...")
            corrector = WinnowManager(alice_entity, bob_entity)
            run_output = (
                show_passes,
                corrector.run_winnow,
                {"k_hamming": args.k_hamming, "num_passes": num_passes},
            )

        # Ejecutamos la corrección (con o sin prints)
        show, func, kwargs = run_output
        if show:
            func(**kwargs)
        else:
            with SuppressPrints():
                func(**kwargs)

        bob_sifted_corrected = bob_entity.key
        bits_revelados = corrector.bits_revealed

        # --- Verificación POST-Corrección ---
        # Comprobamos el resultado de la corrección
        global_qber_corrected = np.mean(alice_sifted != bob_sifted_corrected)

        # Condición 2: ¿Funcionó la corrección? (Debe ser 0%)
        correction_success = global_qber_corrected == 0.0

    else:
        # CASO: SALTAR CORRECCIÓN
        global_qber_corrected = global_qber_raw
        if show_stats:
            if not channel_secure:
                print("[Corrección] SALTADA: El canal es inseguro (R <= 0).")
            elif global_qber_raw == 0:
                print(
                    "[Corrección] SALTADA: QBER es 0%. No es necesario corregir ni revelar paridad."
                )

    if show_stats and channel_secure and global_qber_raw > 0:
        print(f"[GLOBAL] QBER (post-corrección): {global_qber_corrected:.2%}")
        if not correction_success:
            print(
                "❌ [Verificación] FALLO. La corrección no fue perfecta (QBER_post > 0%)."
            )
        else:
            print("✅ [Verificación] ¡ÉxITO! Corrección perfecta (QBER_post = 0%).")

    # --- Privacy Amplification ---
    # Solo se ejecuta si ambas condiciones se cumplen
    if channel_secure and correction_success:
        if show_stats:
            print(f"\n--- Privacy Amplification ---")
            print(
                "Ambas condiciones (Seguridad y Éxito) cumplidas. Generando claves..."
            )

        alice_str = "".join(map(str, alice_sifted))

        # --- Cálculo de Clave Global ---
        secret_bits_global_raw = int(n_sifted * R_global)
        secret_bits_global_final = max(0, secret_bits_global_raw - bits_revelados)
        final_key_global = privacy_amplification(alice_str, secret_bits_global_final)

        if show_stats:
            print(
                f"  [Cálculo Global] Ganancia Teórica (R>0): {secret_bits_global_raw} bits"
            )
            print(
                f"  [Cálculo Global] Coste Corrección (Revelados): -{bits_revelados} bits"
            )
            print(
                f"  [Cálculo Global] CLAVE NETA (Global): {secret_bits_global_final} bits\n"
            )

        # --- Cálculo de Clave por Bloques ---
        # Esta lógica también se ejecuta sobre los datos PRE-corrección,
        # pero solo si la corrección TOTAL tuvo éxito
        final_key_blocks = ""
        num_blocks = math.ceil(len(alice_sifted) / block_size)
        avg_leak_per_block = 0
        if num_blocks > 0:
            avg_leak_per_block = math.ceil(bits_revelados / num_blocks)

            if show_stats:
                print(
                    f"  [Cálculo Bloques] Coste total: {bits_revelados} bits / {num_blocks} bloques"
                )
                print(
                    f"  [Cálculo Bloques] Coste PROMEDIADO por bloque: -{avg_leak_per_block} bits"
                )
                print(
                    f"  [Cálculo Bloques] (Se genera clave si Ganancia > {avg_leak_per_block})\n"
                )

        for i in range(num_blocks):
            idx_start = i * block_size
            idx_end = (i + 1) * block_size
            a = alice_sifted[idx_start:idx_end]
            b = bob_sifted_raw[
                idx_start:idx_end
            ]  # Usamos 'b' (raw) para estimar R local
            if len(a) == 0:
                continue

            qber_local = np.mean(a != b)
            final_len_raw = 0

            if qber_local == 0.0:
                # CASO 1: Bloque Perfecto
                # R=1.0 real. Evitamos H2 y el redondeo de int() que roba bits
                final_len_raw = len(a)
            else:
                # CASO 2: Bloque con error
                H_local = H2(qber_local)
                R_sp_local = max(0.0, 1 - 2 * H_local)
                R_pr_local = max(0.0, 1 - (f_ec + 1.0) * H_local)
                R_local = R_sp_local if use_model == "sp" else R_pr_local

                if R_local <= 0:
                    continue  # Si R es <= 0 el bloque se descarta totalmente

                final_len_raw = int(len(a) * R_local)

            # Usamos la clave de Alice, que sabemos que es idéntica a la de Bob (corregida)
            raw_block = alice_str[idx_start:idx_end]
            final_len = max(0, final_len_raw - avg_leak_per_block)

            if show_stats:
                print(
                    f"    [Bloque {i:2d}] Ganancia: {final_len_raw} bits, Coste: {avg_leak_per_block} bits -> Neto: {final_len} bits"
                )

            block_key = privacy_amplification(raw_block, final_len)
            final_key_blocks += block_key

    else:
        # Si una de las condiciones falla, NO se genera clave.
        if show_stats:
            print(f"\n--- Privacy Amplification ---")
            print("No se cumplen las condiciones. Abortando generación de clave.")
        final_key_global = ""
        final_key_blocks = ""

    if show_stats:
        print(
            f"\n  [Cálculo Bloques] CLAVE NETA (Bloques): {len(final_key_blocks)} bits\n"
        )
    # --- ANÁLISIS Y GRÁFICAS (Opcional) ---
    # Esta sección es solo para análisis, no afecta a la clave generada.

    # Datos PRE-corrección
    block_qbers_pre = []
    block_entropies_pre = []
    block_R_sp_pre = []
    block_R_prac_pre = []
    num_blocks = math.ceil(len(alice_sifted) / block_size)

    for i in range(num_blocks):
        idx_start = i * block_size
        idx_end = (i + 1) * block_size
        a = alice_sifted[idx_start:idx_end]
        b = bob_sifted_raw[idx_start:idx_end]
        if len(a) == 0:
            continue
        qber = np.mean(a != b)
        block_qbers_pre.append(qber)
        H = H2(qber)
        block_entropies_pre.append(H)
        block_R_sp_pre.append(max(0.0, 1 - 2 * H))
        block_R_prac_pre.append(max(0.0, 1 - (f_ec + 1.0) * H))

    R_block_pre = np.array(block_R_sp_pre if use_model == "sp" else block_R_prac_pre)
    usable_mask_pre = R_block_pre > 0

    if show_stats:
        print(
            f"\n[ANÁLISIS BLOQUES PRE] Bloques totales={num_blocks}  Usables(R>0)={usable_mask_pre.sum()}"
        )
        print("Idx | QBER_pre | H_pre | R_pre (teórico)")
        for i in range(len(block_qbers_pre)):
            print(
                f"{i:3d} | {block_qbers_pre[i]:.3f} | {block_entropies_pre[i]:.3f} | {R_block_pre[i]:.3f}"
            )
    if show_plots:
        plot_qber_and_entropy_graphs(
            block_qbers=block_qbers_pre,
            block_entropies=block_entropies_pre,
            R_block=R_block_pre,
            usable_mask=usable_mask_pre,
            title_suffix="(Antes de Corrección)",
        )

    # Datos POST-corrección
    block_qbers_post = []
    block_entropies_post = []
    block_R_sp_post = []
    block_R_prac_post = []
    if num_blocks > 0:
        for i in range(num_blocks):
            idx_start = i * block_size
            idx_end = (i + 1) * block_size
            a = alice_sifted[idx_start:idx_end]
            b_corrected = bob_sifted_corrected[idx_start:idx_end]
            len_min = min(len(a), len(b_corrected))
            qber_corr = (
                np.mean(a[:len_min] != b_corrected[:len_min]) if len_min > 0 else 0.0
            )
            block_qbers_post.append(qber_corr)
            H_post = H2(qber_corr)
            block_entropies_post.append(H_post)
            block_R_sp_post.append(max(0.0, 1 - 2 * H_post))
            block_R_prac_post.append(max(0.0, 1 - (f_ec + 1.0) * H_post))

    R_block_post = np.array(block_R_sp_post if use_model == "sp" else block_R_prac_post)
    usable_mask_post = R_block_post > 0

    if show_stats:
        print(f"\n[ANÁLISIS BLOQUES POST] Mostrando tabla de datos POST-corrección:")
        print("Idx | QBER_post | H_post | R_post (teórico)")
        for i in range(len(block_qbers_post)):
            print(
                f"{i:3d} | {block_qbers_post[i]:.3f} | {block_entropies_post[i]:.3f} | {R_block_post[i]:.3f}"
            )
    if show_plots:
        plot_qber_and_entropy_graphs(
            block_qbers=block_qbers_post,
            block_entropies=block_entropies_post,
            R_block=R_block_post,
            usable_mask=usable_mask_post,
            title_suffix="(Después de Corrección)",
        )

    # --- Comparación Final ---
    if show_stats:
        print("\n--- Comparación ---")
        print(f"Longitud clave global : {len(final_key_global)} bits")
        print(f"Clave final global: {final_key_global[:60]}...")
        print(f"Longitud clave bloques: {len(final_key_blocks)} bits")
        print(f"Clave final por bloques: {final_key_blocks[:60]}...")
        if len(final_key_blocks) > len(final_key_global):
            print("✅ Mejor clave por bloques (se aprovechan tramos buenos)")
        elif len(final_key_blocks) < len(final_key_global):
            print("✅ Mejor clave global (canal homogéneo)")
        else:
            print("⚖️ Ambas estrategias producen lo mismo")

    # Devolvemos las métricas clave para el modo batch
    return (
        global_qber_raw,
        global_qber_corrected,
        len(final_key_global),
        len(final_key_blocks),
    )


# -----------------------------------------------------------------
# --- FIN: FUNCIÓN DE SIMULACIÓN ---
# -----------------------------------------------------------------


if __name__ == "__main__":
    # Forzar salida en UTF-8 para evitar errores con emojis en Windows
    if sys.stdout.encoding != 'utf-8':
        try:
            sys.stdout.reconfigure(encoding='utf-8')
        except AttributeError:
            pass

    # --- Argumentos por línea de comando ---
    parser = argparse.ArgumentParser(
        description="Simulación BB84 o B92 con ataque de Eve y corrección mediante Cascade o Winnow"
    )
    # --- Parámetros básicos ---
    parser.add_argument("-N", type=int, default=1000, help="Número total de qubits")
    parser.add_argument(
        "-alpha",
        type=float,
        default=0.15,
        help="Fracción de qubits interceptados por Eve (0..1)",
    )
    parser.add_argument("-passes", type=int, default=4, help="Número de pasadas")

    # --- Parámetros del protocolo ---
    parser.add_argument(
        "--qkd_protocol",
        choices=["bb84", "b92"],
        default="bb84",
        help="Protocolo QKD a simular (BB84 o B92)",
    )

    parser.add_argument(
        "--protocol",
        choices=["cascade", "winnow"],
        default="cascade",
        help="Protocolo de corrección de errores a usar",
    )
    parser.add_argument(
        "-block_size", type=int, default=20, help="Tamaño inicial del bloque"
    )
    parser.add_argument(
        "-k_hamming",
        type=int,
        default=5,
        help="Parámetro 'k' (bits de paridad) para Winnow (n=2^k-1)",
    )

    # --- Parámetros opcionales / flags ---
    parser.add_argument(
        "--plot", action="store_true", help="Si se activa, se muestran gráficas"
    )

    parser.add_argument(
        "-seed",
        type=int,
        default=None,
        help="Semilla aleatoria para resultados reproducibles (ej. 42)",
    )

    parser.add_argument(
        "--show_stats",
        action="store_true",
        help="Si se activa, se muestran las estadísticas detalladas",
    )
    parser.add_argument(
        "--show_passes",
        action="store_true",
        help="Si se activa, se muestran los pasos para corregir los bits",
    )

    # --- Parámetros de rendimiento / modelo ---
    parser.add_argument(
        "--fec",
        type=float,
        default=1.15,
        help="Eficiencia de corrección de errores f_ec (1=óptimo, 1.1-1.2 típico)",
    )
    parser.add_argument(
        "--use_model",
        choices=["sp", "practical"],
        default="practical",
        help="Modelo de R: 'sp' = 1-2H2(q), 'practical' = 1-(f_ec+1)H2(q)",
    )

    # --- Comparaciones ---
    parser.add_argument(
        "--compare_rates",
        action="store_true",
        help="Si se activa, itera sobre múltiples alphas y compara tasas (ignora -alpha)",
    )
    parser.add_argument(
        "--compare_rates_simple",
        action="store_true",
        help="Si se activa, itera sobre múltiples alphas y compara tasas (ignora -alpha), muestra solo QBER",
    )

    args = parser.parse_args()

    if args.seed is not None:
        print(
            f"⚠️ AVISO: Usando semilla fija (Seed={args.seed}). Los resultados serán deterministas."
        )
        np.random.seed(args.seed)

    # -------------------------------------------------------------------
    # --- ELECCIÓN DE MODO ---
    # -------------------------------------------------------------------

    if args.compare_rates:
        # --- BATCH (Itera sobre alphas y modelos) ---
        print(
            f"--- Iniciando Simulación por Lotes ({args.protocol.upper()}, {args.qkd_protocol.upper()}) ---"
        )

        params_str = f"Parámetros: N={args.N}, passes={args.passes}, f_ec={args.fec}"

        if args.protocol == "cascade":
            params_str += f", block_size={args.block_size}"
        elif args.protocol == "winnow":
            params_str += f", k_hamming={args.k_hamming}"

        print(params_str)

        # Lista de alphas a probar
        alphas_to_test = [0.0, 0.125, 0.25, 0.45, 1.0]
        models_to_test = ["sp", "practical"]

        print(
            "\nModo: Comparando tasas 'sp' vs 'practical' y claves 'global' vs 'bloques'.\n"
        )
        print(
            f"{'Alpha':<6} | {'Modelo':<10} | {'QBER Pre':<10} | {'QBER Post':<10} | {'Key Global':<12} | {'Key Bloques':<12} | {'Mejor':<10}"
        )
        print("-" * 81)

        for alpha in alphas_to_test:
            for model in models_to_test:

                # Llamamos a la función única en modo silencioso
                qber_r, qber_c, key_g, key_b = run_simulation_complete(
                    N=args.N,
                    alpha=alpha,
                    block_size=args.block_size,
                    num_passes=args.passes,
                    f_ec=args.fec,
                    use_model=model,
                    qkd_protocol=args.qkd_protocol,
                    show_plots=args.plot,
                    show_stats=args.show_stats,
                    show_passes=args.show_passes,
                )

                if qber_r is not None:
                    winner = " "
                    if key_b > key_g:
                        winner = "Bloques ✅"
                    elif key_g > key_b:
                        winner = "Global ✅"
                    elif key_g == key_b and key_g > 0:
                        winner = "Empate ⚖️"
                    else:
                        winner = "Ninguna ❌"

                    print(
                        f"{alpha:<6.2f} | {model:<10} | {qber_r:<10.3%} | {qber_c:<10.3%} | {key_g:<12d} | {key_b:<12d} | {winner:<10}"
                    )
                else:
                    print(
                        f"{alpha:<6.2f} | {model:<10} | {'RUN FAILED (insufficient bits)'}"
                    )

            print("-" * 81)  # Separador por cada alpha

        print("\n--- Simulación por Lotes Finalizada ---")
    elif args.compare_rates_simple:
        # --- BATCH SIMPLE (Itera sobre alphas, tabla simple) ---
        print(
            f"--- Iniciando Simulación por Lotes ({args.protocol.upper()}, {args.qkd_protocol.upper()}) ---"
        )

        params_str = f"Parámetros: N={args.N}, passes={args.passes}, f_ec={args.fec}"

        if args.protocol == "cascade":
            params_str += f", block_size={args.block_size}"
        elif args.protocol == "winnow":
            params_str += f", k_hamming={args.k_hamming}"

        print(params_str)

        # Usamos la lista de alphas de tu ejemplo
        alphas_to_test = [0.0, 0.125, 0.25, 0.45, 1.0]

        # Imprimimos la cabecera de tu tabla deseada
        print(
            f"\n{'Alpha':<8} | {'QBER Pre-Corrección':<20} | {'QBER Post-Corrección':<20}"
        )
        print("-" * 52)

        for alpha in alphas_to_test:

            # Llamamos a la función única en modo silencioso
            # Usamos el 'use_model' por defecto (o el que se pasó por argumento)
            qber_r, qber_c, _, _ = run_simulation_complete(
                N=args.N,
                alpha=alpha,
                block_size=args.block_size,
                num_passes=args.passes,
                f_ec=args.fec,
                use_model=args.use_model,  # Usa el modelo de R por defecto
                qkd_protocol=args.qkd_protocol,
                show_plots=args.plot,
                show_stats=args.show_stats,
                show_passes=args.show_passes,
            )

            if qber_r is not None:
                # Imprimimos la fila de la tabla simple
                print(f"{alpha:<8.3f} | {qber_r:<20.4%} | {qber_c:<20.4%}")
            else:
                print(f"{alpha:<8.3f} | {'RUN FAILED (insufficient bits)'}")

        print("\n--- Simulación Finalizada ---")

    else:
        # --- SINGLE ---
        print(
            f"--- Iniciando Simulación en Modo SINGLE ({args.protocol.upper()}, {args.qkd_protocol.upper()}) ---"
        )

        params_str = f"Parámetros: N={args.N}, alpha={args.alpha}, passes={args.passes}, f_ec={args.fec}, use_model={args.use_model}"

        if args.protocol == "cascade":
            params_str += f", block_size={args.block_size}"
        elif args.protocol == "winnow":
            params_str += f", k_hamming={args.k_hamming}"

        print(params_str)

        run_simulation_complete(
            N=args.N,
            alpha=args.alpha,
            block_size=args.block_size,
            num_passes=args.passes,
            f_ec=args.fec,
            use_model=args.use_model,
            qkd_protocol=args.qkd_protocol,
            show_plots=args.plot,
            show_stats=True,
            show_passes=args.show_passes,
        )

        print("\n--- Simulación SINGLE Finalizada ---")

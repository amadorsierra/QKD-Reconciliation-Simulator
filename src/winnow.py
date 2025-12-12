# Author: Amador Sierra González

import numpy as np
import math


class WinnowManager:
    """
    Simula el Canal Clásico Interactivo para el protocolo Winnow.
    Utiliza síndromes de código de Hamming para la corrección.
    """

    def __init__(self, alice_obj, bob_obj):
        self.alice = alice_obj
        self.bob = bob_obj
        self.bits_revealed = 0
        self.key_length = len(self.alice.key)

        # Caché para los índices de paridad de Hamming
        # Guarda los índices relativos para un (i, block_len) dado
        self.hamming_indices_cache = {}

        if self.key_length != len(self.bob.key):
            raise ValueError("Las claves de Alice y Bob tienen longitudes diferentes.")

    def run_winnow(self, k_hamming, num_passes):
        """
        Ejecuta el protocolo Winnow completo

        k_hamming (r): El número de bits de paridad del código.
                       Determina el tamaño del bloque n = 2^k - 1
        num_passes: El número de veces que se baraja y se repite el proceso
        """
        print(f"--- Iniciando Protocolo Winnow Interactivo ---")

        # 'k_hamming' (o 'r') es el número de bits de paridad/síndrome
        r_parity_bits = k_hamming

        # n es el tamaño de bloque ideal para ese código de Hamming
        n_block_size = (2**r_parity_bits) - 1

        if n_block_size <= 0:
            print(f"Error: k_hamming debe ser >= 1. Se recibió {k_hamming}")
            return

        for p in range(num_passes):
            print(f"\n--- PASADA DE CORRECCIÓN {p+1}/{num_passes} ---")

            # Barajado (shuffle) en todas menos la primera pasada
            if p > 0:
                print(f"Barajando claves para la pasada {p+1}...")
                permutation = np.random.permutation(self.key_length)
                inverse_permutation = np.argsort(permutation)

                self.alice.shuffle_key(permutation)
                self.bob.shuffle_key(permutation)

            # Dividir en bloques y comparar síndromes
            num_blocks = math.ceil(self.key_length / n_block_size)
            print(
                f"Usando k={r_parity_bits}, tamaño de bloque ideal n={n_block_size}. Total de bloques: {num_blocks}"
            )

            for j in range(num_blocks):
                idx_start = j * n_block_size
                idx_end = min((j + 1) * n_block_size, self.key_length)
                block_indices = list(range(idx_start, idx_end))

                if not block_indices:
                    continue

                # El último bloque puede ser más corto
                # Ajustamos 'r' para el tamaño de bloque real
                current_block_len = len(block_indices)
                current_r = math.ceil(math.log2(current_block_len + 1))
                if current_r == 0:
                    continue

                # Calcular síndromes (Alice y Bob los calculan localmente)
                syndrome_alice = self._get_syndrome(
                    self.alice, block_indices, current_r
                )
                syndrome_bob = self._get_syndrome(self.bob, block_indices, current_r)

                # Comparar
                # Se revelan 'current_r' bits por CADA bloque, coincidan o no
                self.bits_revealed += current_r

                # Calcular el síndrome de error (XOR)
                error_syndrome = syndrome_alice ^ syndrome_bob

                if error_syndrome != 0:
                    # Error encontrado, el síndrome de error es la
                    # posición (1-indexada) del bit erróneo
                    error_pos_1_indexed = error_syndrome

                    # Convertir a 0-indexado
                    error_pos_0_indexed = error_pos_1_indexed - 1

                    # Asegurarse de que la posición está dentro del bloque
                    if error_pos_0_indexed < current_block_len:
                        # Encontrar el índice global en la clave
                        global_index_to_correct = block_indices[error_pos_0_indexed]

                        print(
                            f"  > [Winnow] Discrepancia en bloque {j}. Error en pos {error_pos_1_indexed} (idx global {global_index_to_correct})."
                        )
                        self.bob.correct_bit(global_index_to_correct)
                    else:
                        # Esto indica 2+ errores en el bloque, el síndrome es inútil
                        print(
                            f"  > [Winnow] Discrepancia en bloque {j}. Síndrome={error_syndrome} (inútil, >2 errores)."
                        )

            # Deshacer el barajado al final de la pasada si se hizo
            if p > 0:
                self.alice.unshuffle_key(inverse_permutation)
                self.bob.unshuffle_key(inverse_permutation)

        print("\n--- Protocolo Winnow Finalizado ---")
        print(f"Total de bits de síndrome revelados: {self.bits_revealed}")

    def _get_syndrome(self, participant, block_indices, r):
        """
        Calcula el síndrome de Hamming de 'r' bits para un participante
        en los 'block_indices' dados
        """
        syndrome = 0
        for i in range(r):
            # i=0 -> bit 1 (2^0)
            # i=1 -> bit 2 (2^1)
            # i=2 -> bit 4 (2^2)

            # Obtener los índices relativos al bloque para esta paridad
            relative_indices = self._get_hamming_indices(i, len(block_indices))

            # Mapear a los índices globales de la clave
            global_indices = [block_indices[idx] for idx in relative_indices]

            if not global_indices:
                continue

            # Calcular la paridad para esos bits
            parity_bit = participant.get_parity(global_indices)

            if parity_bit == 1:
                # Establecer el bit 'i' del síndrome
                syndrome |= 1 << i

        return syndrome

    def _get_hamming_indices(self, i, block_len):
        """
        Obtiene (y guarda en caché) los índices relativos (0-indexados)
        para el i-ésimo bit de paridad de Hamming, para un bloque de
        longitud 'block_len'

        i=0 -> bits con '1' en la pos 1 (1, 3, 5, 7...)
        i=1 -> bits con '1' en la pos 2 (2, 3, 6, 7...)
        i=2 -> bits con '1' en la pos 4 (4, 5, 6, 7...)
        """
        cache_key = (i, block_len)
        if cache_key in self.hamming_indices_cache:
            return self.hamming_indices_cache[cache_key]

        power_of_2 = 1 << i  # 2**i
        indices = []

        for j in range(block_len):
            pos_1_indexed = j + 1
            # Comprobación bitwise:
            # Si el bit 'i' de la posición (1-indexada) está activo...
            if (pos_1_indexed & power_of_2) != 0:
                indices.append(j)  # añadir el índice (0-indexado)

        self.hamming_indices_cache[cache_key] = indices
        return indices

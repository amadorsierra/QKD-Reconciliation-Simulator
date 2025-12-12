# Author: Amador Sierra González

import numpy as np
import math


class CascadeManager:
    """
    Simula el Canal Clásico Interactivo para el protocolo Cascade.
    """

    def __init__(self, alice_obj, bob_obj):
        self.alice = alice_obj
        self.bob = bob_obj
        self.bits_revealed = 0
        self.key_length = len(self.alice.key)

        # Asegurarse de que ambas claves tengan la misma longitud
        if self.key_length != len(self.bob.key):
            raise ValueError("Las claves de Alice y Bob tienen longitudes diferentes.")

    def run_cascade(self, num_passes, initial_block_size):
        """
        Ejecuta el protocolo Cascade completo.

        num_passes: El número de veces que se baraja y se repite el proceso
        initial_block_size: El tamaño de bloque inicial
        """
        print(f"--- Iniciando Protocolo Cascade Interactivo ---")

        for i in range(num_passes):
            print(f"\n--- PASADA DE CORRECCIÓN {i+1}/{num_passes} ---")

            # Barajado (shuffle)
            # Omitimos el barajado en la primera pasada
            if i > 0:
                print(f"Barajando claves para la pasada {i+1}...")
                # Creamos una permutación y su inversa
                permutation = np.random.permutation(self.key_length)
                inverse_permutation = np.argsort(permutation)

                self.alice.shuffle_key(permutation)
                self.bob.shuffle_key(permutation)

            # Dividir en bloques y comparar paridades
            # El tamaño del bloque aumenta en cada pasada para encontrar
            # errores pares que se cancelaron mutuamente.
            current_block_size = initial_block_size * (2**i)
            num_blocks = math.ceil(self.key_length / current_block_size)

            for j in range(num_blocks):
                idx_start = j * current_block_size
                idx_end = min((j + 1) * current_block_size, self.key_length)
                block_indices = list(range(idx_start, idx_end))

                if not block_indices:
                    continue

                # Comparar paridad del bloque inicial
                parity_alice = self.alice.get_parity(block_indices)
                parity_bob = self.bob.get_parity(block_indices)
                self.bits_revealed += 1  # 1 bit (paridad) revelado

                if parity_alice != parity_bob:
                    print(
                        f"  > Discrepancia encontrada en bloque {j} (tamaño {len(block_indices)}). Iniciando búsqueda binaria..."
                    )
                    # Búsqueda Binaria (recursiva)
                    self.binary_search_and_correct(block_indices)

            # Deshacer el barajado al final de la pasada si se hizo
            if i > 0:
                self.alice.unshuffle_key(inverse_permutation)
                self.bob.unshuffle_key(inverse_permutation)

        print("\n--- Protocolo Cascade Finalizado ---")
        print(f"Total de bits de paridad revelados: {self.bits_revealed}")

    def binary_search_and_correct(self, indices):
        # Simula la búsqueda binaria interactiva de forma recursiva.

        # Caso base: el bloque es de 1 bit.
        if len(indices) <= 1:
            print(f"  > Error aislado en índice {indices[0]}.")
            self.bob.correct_bit(indices[0])
            return

        # Dividir el bloque en dos mitades
        mid_point = len(indices) // 2
        left_half_indices = indices[:mid_point]
        right_half_indices = indices[mid_point:]

        if not left_half_indices:
            self.binary_search_and_correct(right_half_indices)
            return
        if not right_half_indices:
            self.binary_search_and_correct(left_half_indices)
            return

        # Intercambio de paridad solo para la primera mitad
        parity_alice_left = self.alice.get_parity(left_half_indices)
        parity_bob_left = self.bob.get_parity(left_half_indices)
        self.bits_revealed += 1

        if parity_alice_left != parity_bob_left:
            # El error está en la mitad izquierda
            self.binary_search_and_correct(left_half_indices)
        else:
            # La paridad de la izquierda coincide, el error debe estar
            # en la mitad derecha (ya que sabíamos que el bloque
            # completo tenía un error impar)
            self.binary_search_and_correct(right_half_indices)

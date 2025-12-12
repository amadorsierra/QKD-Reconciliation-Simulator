# Author: Amador Sierra González

import numpy as np


# --- Clase para ALICE (Emisor) ---
class Alice:
    def __init__(self, sifted_key):
        # Alice solo conoce su propia clave filtrada
        self.key = np.copy(sifted_key)

    def get_parity(self, indices):
        # Calcula la paridad para un conjunto de índices de su clave
        sub_key = self.key[indices]
        return np.sum(sub_key) % 2

    def shuffle_key(self, permutation):
        # Reordena su clave según la permutación de la pasada
        self.key = self.key[permutation]

    def unshuffle_key(self, permutation_inverse):
        # Restaura el orden original de la clave
        self.key = self.key[permutation_inverse]


# --- Clase para BOB (Receptor) ---
class Bob:
    def __init__(self, sifted_key_raw):
        # Bob solo conoce su clave filtrada ruidosa
        self.key = np.copy(sifted_key_raw)

    def get_parity(self, indices):
        # Calcula la paridad para un conjunto de índices de su clave
        sub_key = self.key[indices]
        return np.sum(sub_key) % 2

    def correct_bit(self, index):
        # Voltea un bit en su clave cuando se encuentra un error
        print(f"  [Bob] Corrigiendo bit en el índice {index}")
        self.key[index] = 1 - self.key[index]  # Voltear 0 <-> 1

    def shuffle_key(self, permutation):
        # Reordena su clave según la permutación de la pasada
        self.key = self.key[permutation]

    def unshuffle_key(self, permutation_inverse):
        # Restaura el orden original de la clave
        self.key = self.key[permutation_inverse]

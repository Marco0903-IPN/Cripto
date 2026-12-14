import java.util.Arrays;
import javax.crypto.BadPaddingException;
import javax.crypto.Cipher;
import javax.crypto.IllegalBlockSizeException;
import javax.crypto.SecretKey;

/**
 * Implementación manual de los modos de operación ECB, CBC y CFB (CFB-8)
 * junto con relleno PKCS#7, utilizando únicamente el cifrador de bloque base
 * (ECB/NoPadding) de DES o AES.
 */
public final class ModosOperacion {

    private ModosOperacion() {
    }

    public static byte[] cifrar(
            String algoritmo,
            int tamBloque,
            byte[] datos,
            SecretKey clave,
            String modo,
            byte[] iv
    ) throws Exception {

        String modoNormalizado = normalizarModo(modo);

        return switch (modoNormalizado) {
            case "ECB" -> cifrarECB(algoritmo, tamBloque, datos, clave);
            case "CBC" -> cifrarCBC(algoritmo, tamBloque, datos, clave, iv);
            case "CFB" -> procesarCFB8(algoritmo, tamBloque, datos, clave, iv, true);
            default -> throw new IllegalArgumentException(
                    "Modo " + algoritmo + " no válido: " + modo
            );
        };
    }

    public static byte[] descifrar(
            String algoritmo,
            int tamBloque,
            byte[] datosCifrados,
            SecretKey clave,
            String modo,
            byte[] iv
    ) throws Exception {

        String modoNormalizado = normalizarModo(modo);

        return switch (modoNormalizado) {
            case "ECB" -> descifrarECB(algoritmo, tamBloque, datosCifrados, clave);
            case "CBC" -> descifrarCBC(algoritmo, tamBloque, datosCifrados, clave, iv);
            case "CFB" -> procesarCFB8(algoritmo, tamBloque, datosCifrados, clave, iv, false);
            default -> throw new IllegalArgumentException(
                    "Modo " + algoritmo + " no válido: " + modo
            );
        };
    }

    // --- Modo ECB (Electronic Codebook) con padding PKCS#7 ---

    private static byte[] cifrarECB(
            String algoritmo,
            int tamBloque,
            byte[] datos,
            SecretKey clave
    ) throws Exception {

        byte[] entrada = aplicarPaddingPKCS7(datos, tamBloque);
        byte[] salida = new byte[entrada.length];
        Cipher cifradorBloque = crearCifradorBloque(algoritmo, clave, Cipher.ENCRYPT_MODE);

        for (int i = 0; i < entrada.length; i += tamBloque) {
            cifradorBloque.doFinal(entrada, i, tamBloque, salida, i);
        }

        return salida;
    }

    private static byte[] descifrarECB(
            String algoritmo,
            int tamBloque,
            byte[] datosCifrados,
            SecretKey clave
    ) throws Exception {

        validarLongitudBloques(datosCifrados, tamBloque);

        byte[] descifradoConPadding = new byte[datosCifrados.length];
        Cipher descifradorBloque = crearCifradorBloque(algoritmo, clave, Cipher.DECRYPT_MODE);

        for (int i = 0; i < datosCifrados.length; i += tamBloque) {
            descifradorBloque.doFinal(datosCifrados, i, tamBloque, descifradoConPadding, i);
        }

        return quitarPaddingPKCS7(descifradoConPadding, tamBloque);
    }

    // --- Modo CBC (Cipher Block Chaining) con padding PKCS#7 ---

    private static byte[] cifrarCBC(
            String algoritmo,
            int tamBloque,
            byte[] datos,
            SecretKey clave,
            byte[] iv
    ) throws Exception {

        validarIV(iv, tamBloque);

        byte[] entrada = aplicarPaddingPKCS7(datos, tamBloque);
        byte[] salida = new byte[entrada.length];
        byte[] bloqueXor = new byte[tamBloque];
        byte[] anterior = Arrays.copyOf(iv, tamBloque);
        Cipher cifradorBloque = crearCifradorBloque(algoritmo, clave, Cipher.ENCRYPT_MODE);

        for (int i = 0; i < entrada.length; i += tamBloque) {
            for (int j = 0; j < tamBloque; j++) {
                bloqueXor[j] = (byte) (entrada[i + j] ^ anterior[j]);
            }
            cifradorBloque.doFinal(bloqueXor, 0, tamBloque, salida, i);
            System.arraycopy(salida, i, anterior, 0, tamBloque);
        }

        return salida;
    }

    private static byte[] descifrarCBC(
            String algoritmo,
            int tamBloque,
            byte[] datosCifrados,
            SecretKey clave,
            byte[] iv
    ) throws Exception {

        validarIV(iv, tamBloque);
        validarLongitudBloques(datosCifrados, tamBloque);

        byte[] descifradoConPadding = new byte[datosCifrados.length];
        byte[] bloqueDescifrado = new byte[tamBloque];
        byte[] anterior = Arrays.copyOf(iv, tamBloque);
        Cipher descifradorBloque = crearCifradorBloque(algoritmo, clave, Cipher.DECRYPT_MODE);

        for (int i = 0; i < datosCifrados.length; i += tamBloque) {
            descifradorBloque.doFinal(datosCifrados, i, tamBloque, bloqueDescifrado, 0);
            for (int j = 0; j < tamBloque; j++) {
                descifradoConPadding[i + j] = (byte) (bloqueDescifrado[j] ^ anterior[j]);
            }
            System.arraycopy(datosCifrados, i, anterior, 0, tamBloque);
        }

        return quitarPaddingPKCS7(descifradoConPadding, tamBloque);
    }

    // --- Modo CFB-8 (Cipher Feedback de 8 bits, sin padding) ---

    private static byte[] procesarCFB8(
            String algoritmo,
            int tamBloque,
            byte[] datos,
            SecretKey clave,
            byte[] iv,
            boolean cifrar
    ) throws Exception {

        validarIV(iv, tamBloque);

        byte[] salida = new byte[datos.length];
        byte[] registro = Arrays.copyOf(iv, tamBloque);
        byte[] flujo = new byte[tamBloque];

        // En CFB tanto el cifrado como el descifrado usan la operación de cifrado del bloque.
        Cipher cifradorBloque = crearCifradorBloque(algoritmo, clave, Cipher.ENCRYPT_MODE);

        for (int i = 0; i < datos.length; i++) {
            cifradorBloque.doFinal(registro, 0, tamBloque, flujo, 0);
            byte byteSalida = (byte) (datos[i] ^ flujo[0]);
            salida[i] = byteSalida;

            System.arraycopy(registro, 1, registro, 0, tamBloque - 1);
            registro[tamBloque - 1] = cifrar ? byteSalida : datos[i];
        }

        return salida;
    }

    // --- Padding PKCS#7 (equivalente a PKCS5Padding para bloques de 8 y 16 bytes) ---

    private static byte[] aplicarPaddingPKCS7(byte[] datos, int tamBloque) {

        int relleno = tamBloque - (datos.length % tamBloque);
        byte[] resultado = Arrays.copyOf(datos, datos.length + relleno);
        Arrays.fill(resultado, datos.length, resultado.length, (byte) relleno);
        return resultado;
    }

    private static byte[] quitarPaddingPKCS7(byte[] datos, int tamBloque) throws BadPaddingException {

        if (datos.length == 0 || datos.length % tamBloque != 0) {
            throw new BadPaddingException("Longitud inválida para padding PKCS#7.");
        }

        int relleno = datos[datos.length - 1] & 0xFF;
        if (relleno < 1 || relleno > tamBloque) {
            throw new BadPaddingException("Valor de padding PKCS#7 fuera de rango.");
        }

        int diferencia = 0;
        for (int i = datos.length - relleno; i < datos.length; i++) {
            diferencia |= (datos[i] & 0xFF) ^ relleno;
        }
        if (diferencia != 0) {
            throw new BadPaddingException("Padding PKCS#7 corrupto o clave incorrecta.");
        }

        return Arrays.copyOf(datos, datos.length - relleno);
    }

    // --- Utilidades de cifrador de bloque y validación ---

    private static Cipher crearCifradorBloque(
            String algoritmo,
            SecretKey clave,
            int operacion
    ) throws Exception {

        Cipher cipher = Cipher.getInstance(algoritmo + "/ECB/NoPadding");
        cipher.init(operacion, clave);
        return cipher;
    }

    private static String normalizarModo(String modo) {

        if (modo == null) {
            throw new IllegalArgumentException("El modo de cifrado es obligatorio.");
        }
        return modo.toUpperCase();
    }

    private static void validarLongitudBloques(byte[] datos, int tamBloque)
            throws IllegalBlockSizeException {

        if (datos.length == 0 || datos.length % tamBloque != 0) {
            throw new IllegalBlockSizeException(
                    "Los datos cifrados deben ser múltiplo del tamaño de bloque (" + tamBloque + " bytes)."
            );
        }
    }

    private static void validarIV(byte[] iv, int tamBloque) {

        if (iv == null || iv.length != tamBloque) {
            throw new IllegalArgumentException(
                    "Se requiere un IV de exactamente " + tamBloque + " bytes."
            );
        }
    }
}

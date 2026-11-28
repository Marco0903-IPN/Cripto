
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

public class HillManager {

    // ==========================================
    // 1. CONSTANTES
    // ==========================================

    private static final int ITERACIONES = 600000;
    private static final int LONGITUD_SALT = 16;
    private static final int LONGITUD_CLAVE_HMAC = 32;

    private static final int MODULO = 256;
    private static final int TAM_BLOQUE = 2;

    private static final SecureRandom RANDOM = new SecureRandom();

    // ==========================================
    // 2. CONTENEDOR DE CLAVES
    // ==========================================

    public static class Claves {

        public final int[][] claveHill;
        public final int[][] inversaHill;
        public final SecretKey claveHMAC;

        public Claves(
                int[][] claveHill,
                int[][] inversaHill,
                SecretKey claveHMAC) {

            this.claveHill = copiarMatriz(claveHill);
            this.inversaHill = copiarMatriz(inversaHill);
            this.claveHMAC = claveHMAC;
        }
    }

    // ==========================================
    // 3. GENERAR SALT E IV
    // ==========================================

    public static byte[] generarSalt() {

        byte[] salt = new byte[LONGITUD_SALT];

        RANDOM.nextBytes(salt);

        return salt;
    }

    public static byte[] generarIV() {

        byte[] iv = new byte[TAM_BLOQUE];

        RANDOM.nextBytes(iv);

        return iv;
    }

    // ==========================================
    // 4. DERIVAR CLAVES
    // ==========================================

    public static Claves generarClaves(
            char[] contraseña,
            byte[] salt) throws Exception {

        if (contraseña == null || contraseña.length == 0) {
            throw new IllegalArgumentException(
                    "La contraseña no puede estar vacía."
            );
        }

        if (salt == null || salt.length != LONGITUD_SALT) {
            throw new IllegalArgumentException(
                    "El salt debe tener exactamente 16 bytes."
            );
        }

        // Se derivan 256 bits para HMAC y 24 bits
        // adicionales para generar la matriz Hill.

        PBEKeySpec especificacion = new PBEKeySpec(
                contraseña,
                salt,
                ITERACIONES,
                280
        );

        byte[] derivada = null;

        try {

            SecretKeyFactory fabrica =
                    SecretKeyFactory.getInstance(
                            "PBKDF2WithHmacSHA256"
                    );

            derivada = fabrica.generateSecret(
                    especificacion
            ).getEncoded();

            // Separar los primeros 32 bytes para HMAC.

            byte[] bytesHMAC = Arrays.copyOfRange(
                    derivada, 0, 32
            );

            SecretKey claveHMAC = new SecretKeySpec(
                    bytesHMAC,
                    "HmacSHA256"
            );

            // Los siguientes tres bytes ayudan a generar
            // los elementos variables de la matriz.

            int b = derivada[32] & 0xFF;
            int c = derivada[33] & 0xFF;
            int d = derivada[34] & 0xFF;

            // La primera posición se mantiene en uno.
            int a = 1;

            // Se garantiza un determinante impar.
            // Esto permite calcular su inverso módulo 256.

            int determinante = Math.floorMod(
                    a * d - b * c,
                    MODULO
            );

            if (determinante % 2 == 0) {
                d = (d + 1) % MODULO;
            }

            int[][] matriz = {
                    {a, b},
                    {c, d}
            };

            int[][] inversa = calcularInversa(matriz);

            Arrays.fill(bytesHMAC, (byte) 0);

            return new Claves(
                    matriz,
                    inversa,
                    claveHMAC
            );

        } finally {

            especificacion.clearPassword();

            if (derivada != null) {
                Arrays.fill(derivada, (byte) 0);
            }
        }
    }

    // ==========================================
    // 5. CALCULAR INVERSO MODULAR
    // ==========================================

    private static int calcularInversoModular(
            int numero,
            int modulo) {

        numero = Math.floorMod(numero, modulo);

        for (int i = 1; i < modulo; i++) {

            if ((numero * i) % modulo == 1) {
                return i;
            }
        }

        throw new IllegalArgumentException(
                "No existe inverso modular."
        );
    }

    // ==========================================
    // 6. CALCULAR MATRIZ INVERSA
    // ==========================================

    private static int[][] calcularInversa(
            int[][] matriz) {

        int a = matriz[0][0];
        int b = matriz[0][1];
        int c = matriz[1][0];
        int d = matriz[1][1];

        int determinante = Math.floorMod(
                a * d - b * c,
                MODULO
        );

        int inversoDeterminante =
                calcularInversoModular(
                        determinante,
                        MODULO
                );

        int[][] inversa = new int[2][2];

        inversa[0][0] = Math.floorMod(
                inversoDeterminante * d,
                MODULO
        );

        inversa[0][1] = Math.floorMod(
                inversoDeterminante * (-b),
                MODULO
        );

        inversa[1][0] = Math.floorMod(
                inversoDeterminante * (-c),
                MODULO
        );

        inversa[1][1] = Math.floorMod(
                inversoDeterminante * a,
                MODULO
        );

        return inversa;
    }

    // ==========================================
    // 7. CIFRAR
    // ==========================================

    public static byte[] cifrar(
            byte[] datos,
            int[][] matriz,
            String modo,
            byte[] iv) {

        validarDatos(datos, matriz, modo, iv);

        return procesar(
                datos,
                matriz,
                modo,
                iv,
                false
        );
    }

    // ==========================================
    // 8. DESCIFRAR
    // ==========================================

    public static byte[] descifrar(
            byte[] datos,
            int[][] matrizInversa,
            String modo,
            byte[] iv) {

        validarDatos(datos, matrizInversa, modo, iv);

        return procesar(
                datos,
                matrizInversa,
                modo,
                iv,
                true
        );
    }

    // ==========================================
    // 9. PROCESAMIENTO DE BLOQUES
    // ==========================================

    private static byte[] procesar(
            byte[] datos,
            int[][] matriz,
            String modo,
            byte[] iv,
            boolean descifrar) {

        byte[] resultado = new byte[datos.length];

        byte[] anterior = new byte[TAM_BLOQUE];

        if (!modo.equals("ECB")) {
            System.arraycopy(
                    iv,
                    0,
                    anterior,
                    0,
                    TAM_BLOQUE
            );
        }

        for (int i = 0; i < datos.length; i += TAM_BLOQUE) {

            int x = datos[i] & 0xFF;
            int y = datos[i + 1] & 0xFF;

            int primero;
            int segundo;

            // ======================================
            // ECB
            // ======================================

            if (modo.equals("ECB")) {

                int[] bloque = multiplicar(
                        matriz,
                        x,
                        y
                );

                primero = bloque[0];
                segundo = bloque[1];

            }

            // ======================================
            // CBC
            // ======================================

            else if (modo.equals("CBC")) {

                if (!descifrar) {

                    // Cifrado:
                    // Primero se combina el bloque
                    // con el bloque anterior.

                    x ^= anterior[0] & 0xFF;
                    y ^= anterior[1] & 0xFF;

                    int[] bloque = multiplicar(
                            matriz,
                            x,
                            y
                    );

                    primero = bloque[0];
                    segundo = bloque[1];

                    anterior[0] = (byte) primero;
                    anterior[1] = (byte) segundo;

                } else {

                    // Descifrado:
                    // Se aplica la matriz inversa
                    // y después se combina con el anterior.

                    int[] bloque = multiplicar(
                            matriz,
                            x,
                            y
                    );

                    primero = bloque[0] ^
                            (anterior[0] & 0xFF);

                    segundo = bloque[1] ^
                            (anterior[1] & 0xFF);

                    anterior[0] = (byte) x;
                    anterior[1] = (byte) y;
                }
            }

            // ======================================
            // CFB
            // ======================================

            else {

                int[] flujo = multiplicar(
                        matriz,
                        anterior[0] & 0xFF,
                        anterior[1] & 0xFF
                );

                primero = x ^ flujo[0];
                segundo = y ^ flujo[1];

                // En CFB se guarda el bloque cifrado.
                // Durante el descifrado se utiliza
                // el bloque cifrado recibido.

                if (!descifrar) {

                    anterior[0] = (byte) primero;
                    anterior[1] = (byte) segundo;

                } else {

                    anterior[0] = (byte) x;
                    anterior[1] = (byte) y;
                }
            }

            resultado[i] = (byte) primero;
            resultado[i + 1] = (byte) segundo;
        }

        return resultado;
    }

    // ==========================================
    // 10. MULTIPLICACIÓN DE MATRIZ
    // ==========================================

    private static int[] multiplicar(
            int[][] matriz,
            int x,
            int y) {

        int primero = Math.floorMod(
                matriz[0][0] * x +
                matriz[0][1] * y,
                MODULO
        );

        int segundo = Math.floorMod(
                matriz[1][0] * x +
                matriz[1][1] * y,
                MODULO
        );

        return new int[]{
                primero,
                segundo
        };
    }

    // ==========================================
    // 11. VALIDACIONES
    // ==========================================

    private static void validarDatos(
            byte[] datos,
            int[][] matriz,
            String modo,
            byte[] iv) {

        if (datos == null || matriz == null) {
            throw new IllegalArgumentException(
                    "Los datos y la matriz son obligatorios."
            );
        }

        if (datos.length % TAM_BLOQUE != 0) {
            throw new IllegalArgumentException(
                    "La cantidad de bytes debe ser par."
            );
        }

        validarMatriz(matriz);

        if (modo == null) {
            throw new IllegalArgumentException(
                    "El modo no puede ser nulo."
            );
        }

        String modoNormalizado = modo.toUpperCase();

        if (!modoNormalizado.equals("ECB") &&
            !modoNormalizado.equals("CBC") &&
            !modoNormalizado.equals("CFB")) {

            throw new IllegalArgumentException(
                    "Modo de operación no válido."
            );
        }

        if (modoNormalizado.equals("ECB")) {

            if (iv != null && iv.length != 0) {
                throw new IllegalArgumentException(
                        "ECB no debe utilizar IV."
                );
            }

        } else {

            if (iv == null || iv.length != TAM_BLOQUE) {
                throw new IllegalArgumentException(
                        "CBC y CFB requieren un IV de 2 bytes."
                );
            }
        }
    }

    private static void validarMatriz(int[][] matriz) {

        if (matriz.length != 2 ||
            matriz[0] == null ||
            matriz[1] == null ||
            matriz[0].length != 2 ||
            matriz[1].length != 2) {

            throw new IllegalArgumentException(
                    "La matriz debe ser de 2x2."
            );
        }

        for (int[] fila : matriz) {
            for (int valor : fila) {

                if (valor < 0 || valor >= MODULO) {
                    throw new IllegalArgumentException(
                            "Los valores deben estar entre 0 y 255."
                    );
                }
            }
        }
    }

    private static int[][] copiarMatriz(int[][] matriz) {

        return new int[][]{
                Arrays.copyOf(matriz[0], 2),
                Arrays.copyOf(matriz[1], 2)
        };
    }

    // ==========================================
    // 12. GENERAR HMAC
    // ==========================================

    public static byte[] generarHMAC(
            byte[] datos,
            SecretKey claveHMAC) throws Exception {

        Mac mac = Mac.getInstance("HmacSHA256");

        mac.init(claveHMAC);

        return mac.doFinal(datos);
    }

    // ==========================================
    // 13. VERIFICAR HMAC
    // ==========================================

    public static boolean verificarHMAC(
            byte[] datos,
            SecretKey claveHMAC,
            byte[] hmacRecibido) throws Exception {

        if (hmacRecibido == null) {
            return false;
        }

        byte[] hmacCalculado = generarHMAC(
                datos,
                claveHMAC
        );

        return MessageDigest.isEqual(
                hmacCalculado,
                hmacRecibido
        );
    }
}

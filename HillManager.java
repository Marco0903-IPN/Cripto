import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.HexFormat;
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

    public static final int MODULO = 256;
    public static final int TAM_BLOQUE = 2;

    private static final SecureRandom RANDOM = new SecureRandom();

    // ==========================================
    // 2. CONTENEDORES DE CLAVES Y DIAGNOSTICO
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

    public record InfoMatrizHill(
            int[][] matriz,
            int determinante,
            int mcd,
            boolean invertible,
            int inversoDeterminante,
            int[][] matrizInversa,
            String mensaje
    ) {}

    // ==========================================
    // 3. GENERAR SALT, IV Y MATRIZ ALEATORIA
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

    public static int[][] generarMatrizAleatoria() {

        while (true) {

            int[][] candidata = {
                    {RANDOM.nextInt(MODULO), RANDOM.nextInt(MODULO)},
                    {RANDOM.nextInt(MODULO), RANDOM.nextInt(MODULO)}
            };

            int det = calcularDeterminante(candidata);

            if (mcd(det, MODULO) == 1) {
                return candidata;
            }
        }
    }

    // ==========================================
    // 4. DERIVAR CLAVES DESDE CONTRASEÑA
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

        // Se derivan 256 bits (32 bytes) para HMAC y 32 bits
        // (4 bytes) para los elementos a, b, c, d de la matriz Hill.
        PBEKeySpec especificacion = new PBEKeySpec(
                contraseña,
                salt,
                ITERACIONES,
                (LONGITUD_CLAVE_HMAC + 4) * 8
        );

        byte[] derivada = null;
        byte[] bytesHMAC = null;

        try {

            SecretKeyFactory fabrica =
                    SecretKeyFactory.getInstance(
                            "PBKDF2WithHmacSHA256"
                    );

            derivada = fabrica.generateSecret(
                    especificacion
            ).getEncoded();

            // Separar los primeros 32 bytes para HMAC.
            bytesHMAC = Arrays.copyOfRange(
                    derivada, 0, LONGITUD_CLAVE_HMAC
            );

            SecretKey claveHMAC = new SecretKeySpec(
                    bytesHMAC,
                    "HmacSHA256"
            );

            // Los siguientes 4 bytes forman la matriz 2x2 sin fijar a = 1.
            int a = derivada[32] & 0xFF;
            int b = derivada[33] & 0xFF;
            int c = derivada[34] & 0xFF;
            int d = derivada[35] & 0xFF;

            // Garantizar que det(K) = (a*d - b*c) mod 256 sea impar
            // para que MCD(det(K), 256) == 1.
            if ((b * c) % 2 == 0) {
                if (a % 2 == 0) {
                    a = (a + 1) % MODULO;
                }
                if (d % 2 == 0) {
                    d = (d + 1) % MODULO;
                }
            } else {
                if ((a * d) % 2 != 0) {
                    d = (d + 1) % MODULO;
                }
            }

            int[][] matriz = {
                    {a, b},
                    {c, d}
            };

            validarMatriz(matriz);
            int[][] inversa = calcularInversa(matriz);

            return new Claves(
                    matriz,
                    inversa,
                    claveHMAC
            );

        } finally {

            especificacion.clearPassword();

            if (bytesHMAC != null) {
                Arrays.fill(bytesHMAC, (byte) 0);
            }

            if (derivada != null) {
                Arrays.fill(derivada, (byte) 0);
            }
        }
    }

    // ==========================================
    // 5. ALGORITMO EXTENDIDO DE EUCLIDES Y MCD
    // ==========================================

    public static int mcd(int a, int b) {

        int x = Math.abs(a);
        int y = Math.abs(b);

        while (y != 0) {
            int residuo = x % y;
            x = y;
            y = residuo;
        }

        return x;
    }

    /**
     * Algoritmo Extendido de Euclides (AEE).
     * Retorna un arreglo [mcd, x, y] tal que: a*x + b*y = mcd(a, b).
     */
    public static int[] algoritmoExtendidoEuclides(int a, int b) {

        if (b == 0) {
            return new int[]{Math.abs(a), a >= 0 ? 1 : -1, 0};
        }

        int rAnterior = a;
        int rActual = b;

        int xAnterior = 1;
        int xActual = 0;

        int yAnterior = 0;
        int yActual = 1;

        while (rActual != 0) {

            int cociente = Math.floorDiv(rAnterior, rActual);

            int rSiguiente = rAnterior - cociente * rActual;
            rAnterior = rActual;
            rActual = rSiguiente;

            int xSiguiente = xAnterior - cociente * xActual;
            xAnterior = xActual;
            xActual = xSiguiente;

            int ySiguiente = yAnterior - cociente * yActual;
            yAnterior = yActual;
            yActual = ySiguiente;
        }

        if (rAnterior < 0) {
            rAnterior = -rAnterior;
            xAnterior = -xAnterior;
            yAnterior = -yAnterior;
        }

        return new int[]{rAnterior, xAnterior, yAnterior};
    }

    public static int calcularInversoModular(
            int numero,
            int modulo) {

        if (modulo <= 1) {
            throw new IllegalArgumentException(
                    "El modulo debe ser mayor que 1."
            );
        }

        int a = Math.floorMod(numero, modulo);
        int[] aee = algoritmoExtendidoEuclides(a, modulo);

        if (aee[0] != 1) {
            throw new IllegalArgumentException(
                    "No existe inverso modular porque MCD("
                    + a + ", " + modulo + ") = " + aee[0] + " != 1."
            );
        }

        return Math.floorMod(aee[1], modulo);
    }

    // ==========================================
    // 6. DETERMINANTE, INVERSA Y CONSULTA DE MATRIZ
    // ==========================================

    public static int calcularDeterminante(int[][] matriz) {

        validarDimensionesYRango(matriz);

        int a = matriz[0][0];
        int b = matriz[0][1];
        int c = matriz[1][0];
        int d = matriz[1][1];

        return Math.floorMod(a * d - b * c, MODULO);
    }

    public static int[][] calcularInversa(
            int[][] matriz) {

        validarMatriz(matriz);

        int a = matriz[0][0];
        int b = matriz[0][1];
        int c = matriz[1][0];
        int d = matriz[1][1];

        int determinante = calcularDeterminante(matriz);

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

    public static InfoMatrizHill analizarMatriz(int[][] matriz) {

        validarDimensionesYRango(matriz);

        int det = calcularDeterminante(matriz);
        int divisor = mcd(det, MODULO);
        boolean invertible = (divisor == 1);

        if (!invertible) {
            String msg = "NO INVERTIBLE en Z_256: det(K) = " + det
                    + " (par), MCD(" + det + ", 256) = " + divisor + " != 1.";
            return new InfoMatrizHill(
                    copiarMatriz(matriz),
                    det,
                    divisor,
                    false,
                    -1,
                    null,
                    msg
            );
        }

        int invDet = calcularInversoModular(det, MODULO);
        int[][] inversa = calcularInversa(matriz);
        String msg = "VALIDA en Z_256: det(K) = " + det
                + " (impar), MCD(" + det + ", 256) = 1, det(K)^-1 = " + invDet + ".";

        return new InfoMatrizHill(
                copiarMatriz(matriz),
                det,
                divisor,
                true,
                invDet,
                inversa,
                msg
        );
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

        String modoNormalizado = modo.toUpperCase();
        byte[] resultado = new byte[datos.length];

        byte[] anterior = new byte[TAM_BLOQUE];

        if (!modoNormalizado.equals("ECB")) {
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

            if (modoNormalizado.equals("ECB")) {

                int[] bloque = multiplicar(
                        matriz,
                        x,
                        y
                );

                primero = bloque[0];
                segundo = bloque[1];

            } else if (modoNormalizado.equals("CBC")) {

                if (!descifrar) {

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

            } else {

                int[] flujo = multiplicar(
                        matriz,
                        anterior[0] & 0xFF,
                        anterior[1] & 0xFF
                );

                primero = x ^ flujo[0];
                segundo = y ^ flujo[1];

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
    // 11. VALIDACIONES Y UTILIDADES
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

    private static void validarDimensionesYRango(int[][] matriz) {

        if (matriz == null ||
            matriz.length != 2 ||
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
                            "Los valores de la matriz deben estar entre 0 y 255."
                    );
                }
            }
        }
    }

    public static void validarMatriz(int[][] matriz) {

        validarDimensionesYRango(matriz);

        int determinante = calcularDeterminante(matriz);
        int divisor = mcd(determinante, MODULO);

        if (divisor != 1) {
            throw new IllegalArgumentException(
                    "La matriz Hill no es invertible modulo 256: det(K) = "
                    + determinante + ", MCD(" + determinante + ", 256) = "
                    + divisor + " != 1 (el determinante debe ser impar)."
            );
        }
    }

    public static int[][] copiarMatriz(int[][] matriz) {

        return new int[][]{
                Arrays.copyOf(matriz[0], 2),
                Arrays.copyOf(matriz[1], 2)
        };
    }

    public static String formatearMatriz(int[][] matriz) {

        if (matriz == null) {
            return "No disponible";
        }

        return "[" + matriz[0][0] + ", " + matriz[0][1] + "]\n"
             + "[" + matriz[1][0] + ", " + matriz[1][1] + "]";
    }

    public static String formatearHex(byte[] datos) {

        if (datos == null || datos.length == 0) {
            return "-";
        }

        return HexFormat.of().withUpperCase().formatHex(datos);
    }

    public static byte[] parsearHex(String hex) {

        if (hex == null || hex.isBlank()) {
            throw new IllegalArgumentException("La cadena hexadecimal no puede estar vacia.");
        }

        String limpio = hex.replaceAll("\\s+", "");
        if (limpio.length() % 2 != 0) {
            throw new IllegalArgumentException("La cadena hexadecimal debe tener longitud par.");
        }

        return HexFormat.of().parseHex(limpio);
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

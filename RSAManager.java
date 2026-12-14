import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.interfaces.RSAKey;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;

public class RSAManager {

    public static final int TAMANO_LLAVE = 2048;

    private static final String ALGORITMO = "RSA";

    private static final String TRANSFORMACION =
            "RSA/ECB/OAEPWithSHA-256AndMGF1Padding";

    private static final OAEPParameterSpec PARAMETROS_OAEP =
            new OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT);

    // ==========================================
    // 1. GENERACION DE PAR DE LLAVES RSA
    // ==========================================

    public static KeyPair generarLlaves() throws GeneralSecurityException {
        return generarLlaves(TAMANO_LLAVE);
    }

    public static KeyPair generarLlaves(int tamanoBits) throws GeneralSecurityException {

        if (tamanoBits != 1024 && tamanoBits != 2048 && tamanoBits != 4096) {
            throw new IllegalArgumentException(
                    "Tamano de llave RSA no soportado (use 1024, 2048 o 4096 bits)."
            );
        }

        KeyPairGenerator generador = KeyPairGenerator.getInstance(ALGORITMO);
        generador.initialize(tamanoBits);
        return generador.generateKeyPair();
    }

    public static KeyPair generarYGuardarParLlaves(
            File archivoPublica,
            File archivoPrivada
    ) throws GeneralSecurityException, IOException {
        return generarYGuardarParLlaves(TAMANO_LLAVE, archivoPublica, archivoPrivada);
    }

    public static KeyPair generarYGuardarParLlaves(
            int tamanoBits,
            File archivoPublica,
            File archivoPrivada
    ) throws GeneralSecurityException, IOException {

        if (archivoPublica == null || archivoPrivada == null) {
            throw new IllegalArgumentException(
                    "Los archivos destino para la llave publica y privada son obligatorios."
            );
        }

        KeyPair par = generarLlaves(tamanoBits);
        validarParLlaves(par.getPublic(), par.getPrivate());

        guardarLlavePublica(par.getPublic(), archivoPublica);
        guardarClavePrivada(par.getPrivate(), archivoPrivada);

        return par;
    }

    // ==========================================
    // 2. VALIDACION Y CONSULTA DE LLAVES RSA
    // ==========================================

    public static void validarLlavePublica(PublicKey llavePublica) {

        if (!(llavePublica instanceof RSAPublicKey rsaPub)) {
            throw new IllegalArgumentException("La llave proporcionada no es una llave publica RSA valida.");
        }

        int bits = rsaPub.getModulus().bitLength();
        if (bits < 1024) {
            throw new IllegalArgumentException("Modulo RSA demasiado pequeno (" + bits + " bits).");
        }

        if (rsaPub.getPublicExponent().intValue() < 3) {
            throw new IllegalArgumentException("Exponente publico RSA no valido.");
        }
    }

    public static void validarLlavePrivada(PrivateKey llavePrivada) {

        if (!(llavePrivada instanceof RSAPrivateKey rsaPriv)) {
            throw new IllegalArgumentException("La llave proporcionada no es una llave privada RSA valida.");
        }

        int bits = rsaPriv.getModulus().bitLength();
        if (bits < 1024) {
            throw new IllegalArgumentException("Modulo RSA demasiado pequeno (" + bits + " bits).");
        }
    }

    public static boolean validarParLlaves(
            PublicKey llavePublica,
            PrivateKey llavePrivada
    ) throws GeneralSecurityException {

        validarLlavePublica(llavePublica);
        validarLlavePrivada(llavePrivada);

        RSAPublicKey pub = (RSAPublicKey) llavePublica;
        RSAPrivateKey priv = (RSAPrivateKey) llavePrivada;

        if (!pub.getModulus().equals(priv.getModulus())) {
            throw new IllegalArgumentException(
                    "La llave publica y la llave privada NO pertenecen al mismo par (modulos distintos)."
            );
        }

        // Prueba criptografica de consistencia con OAEP-SHA256
        byte[] prueba = "VALIDACION-PAR-RSA".getBytes(StandardCharsets.UTF_8);
        byte[] cifrado = cifrar(prueba, pub);
        byte[] descifrado = descifrar(cifrado, priv);

        if (!Arrays.equals(prueba, descifrado)) {
            throw new GeneralSecurityException(
                    "Fallo la comprobacion matematica de cifrado/descifrado del par RSA."
            );
        }

        return true;
    }

    public static String obtenerResumenLlave(Key llave) {

        if (!(llave instanceof RSAKey rsaKey)) {
            return "Llave no RSA";
        }

        int bits = rsaKey.getModulus().bitLength();
        int bloqueCifrado = obtenerTamanoBloque(llave);
        String tipo = (llave instanceof PublicKey) ? "Publica (X.509)" : "Privada (PKCS#8)";
        String b64 = Base64.getEncoder().encodeToString(llave.getEncoded());
        String huella = b64.length() > 24
                ? b64.substring(0, 12) + "..." + b64.substring(b64.length() - 12)
                : b64;

        if (llave instanceof PublicKey) {
            int maxDatos = bloqueCifrado - 2 * 32 - 2;
            return String.format(
                    "RSA-%d %s | Bloque: %d B (Max datos OAEP: %d B) | %s",
                    bits, tipo, bloqueCifrado, maxDatos, huella
            );
        }

        return String.format(
                "RSA-%d %s | Bloque: %d B | %s",
                bits, tipo, bloqueCifrado, huella
        );
    }

    // ==========================================
    // 3. CIFRADO Y DESCIFRADO RSA (BLOQUES OAEP)
    // ==========================================

    public static byte[] cifrar(
            byte[] datos,
            PublicKey llavePublica
    ) throws GeneralSecurityException {

        if (datos == null || llavePublica == null) {
            throw new IllegalArgumentException(
                    "Los datos y la llave publica no pueden ser nulos."
            );
        }

        validarLlavePublica(llavePublica);

        Cipher cifrador = Cipher.getInstance(TRANSFORMACION);
        cifrador.init(
                Cipher.ENCRYPT_MODE,
                llavePublica,
                PARAMETROS_OAEP
        );

        // Tamano del modulo RSA en bytes
        int tamanoBloqueRSA = obtenerTamanoBloque(llavePublica);

        // OAEP-SHA256 reserva 2 * 32 + 2 = 66 bytes
        int tamanoBloqueOriginal = tamanoBloqueRSA - 2 * 32 - 2;

        if (tamanoBloqueOriginal <= 0) {
            throw new IllegalArgumentException(
                    "La llave RSA es demasiado pequeña para OAEP-SHA256."
            );
        }

        ByteArrayOutputStream resultado = new ByteArrayOutputStream();

        for (int posicion = 0; posicion < datos.length; posicion += tamanoBloqueOriginal) {
            int longitud = Math.min(tamanoBloqueOriginal, datos.length - posicion);
            byte[] bloque = Arrays.copyOfRange(datos, posicion, posicion + longitud);
            byte[] bloqueCifrado = cifrador.doFinal(bloque);
            resultado.write(bloqueCifrado, 0, bloqueCifrado.length);
        }

        return resultado.toByteArray();
    }

    public static byte[] descifrar(
            byte[] datosCifrados,
            PrivateKey llavePrivada
    ) throws GeneralSecurityException {

        if (datosCifrados == null || llavePrivada == null) {
            throw new IllegalArgumentException(
                    "Los datos y la llave privada no pueden ser nulos."
            );
        }

        validarLlavePrivada(llavePrivada);

        Cipher descifrador = Cipher.getInstance(TRANSFORMACION);
        descifrador.init(Cipher.DECRYPT_MODE, llavePrivada, PARAMETROS_OAEP);

        int tamanoBloqueRSA = obtenerTamanoBloque(llavePrivada);

        if (datosCifrados.length % tamanoBloqueRSA != 0) {
            throw new IllegalArgumentException(
                    "Los datos cifrados tienen una longitud invalida para una llave RSA de "
                    + (tamanoBloqueRSA * 8) + " bits."
            );
        }

        ByteArrayOutputStream resultado = new ByteArrayOutputStream();

        for (int posicion = 0; posicion < datosCifrados.length; posicion += tamanoBloqueRSA) {
            byte[] bloque = Arrays.copyOfRange(datosCifrados, posicion, posicion + tamanoBloqueRSA);
            byte[] bloqueDescifrado = descifrador.doFinal(bloque);
            resultado.write(bloqueDescifrado, 0, bloqueDescifrado.length);
        }

        return resultado.toByteArray();
    }

    public static int obtenerTamanoBloque(Key llave) {

        if (!(llave instanceof RSAKey llaveRSA)) {
            throw new IllegalArgumentException("La llave proporcionada no es una llave RSA.");
        }

        return (llaveRSA.getModulus().bitLength() + 7) / 8;
    }

    // ==========================================
    // 4. PERSISTENCIA DE LLAVES (.KEY)
    // ==========================================

    public static void guardarLlavePublica(PublicKey llave, File destino) throws IOException {
        validarLlavePublica(llave);
        Files.write(destino.toPath(), llave.getEncoded());
    }

    public static void guardarClavePrivada(PrivateKey llave, File destino) throws IOException {
        validarLlavePrivada(llave);
        Files.write(destino.toPath(), llave.getEncoded());
    }

    public static void guardarLlavePrivada(PrivateKey llave, File destino) throws IOException {
        guardarClavePrivada(llave, destino);
    }

    public static PublicKey cargarLlavePublica(File archivo) throws Exception {

        if (archivo == null || !archivo.isFile()) {
            throw new IOException("El archivo de llave publica no existe.");
        }

        byte[] datos = Files.readAllBytes(archivo.toPath());
        KeyFactory factory = KeyFactory.getInstance(ALGORITMO);
        PublicKey pub = factory.generatePublic(new X509EncodedKeySpec(datos));
        validarLlavePublica(pub);
        return pub;
    }

    public static PrivateKey cargarLlavePrivada(File archivo) throws Exception {

        if (archivo == null || !archivo.isFile()) {
            throw new IOException("El archivo de llave privada no existe.");
        }

        byte[] datos = Files.readAllBytes(archivo.toPath());
        KeyFactory factory = KeyFactory.getInstance(ALGORITMO);
        PrivateKey priv = factory.generatePrivate(new PKCS8EncodedKeySpec(datos));
        validarLlavePrivada(priv);
        return priv;
    }
}

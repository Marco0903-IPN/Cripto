import java.io.ByteArrayOutputStream;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.GeneralSecurityException;
import java.security.interfaces.RSAKey;
import java.security.spec.MGF1ParameterSpec;
import java.util.Arrays;

import javax.crypto.Cipher;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.security.KeyFactory;
import java.security.spec.X509EncodedKeySpec;
import java.security.spec.PKCS8EncodedKeySpec;

public class RSAManager {

    private static final int TAMANO_LLAVE = 2048;

    private static final String ALGORITMO = "RSA";

    private static final String TRANSFORMACION =
            "RSA/ECB/OAEPWithSHA-256AndMGF1Padding";
    
    private static final OAEPParameterSpec PARAMETROS_OAEP = 
            new OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT);
    
    //Generacion de par de llaves RSA

    public static KeyPair generarLlaves() throws GeneralSecurityException {

        KeyPairGenerator generador = KeyPairGenerator.getInstance(ALGORITMO);

        generador.initialize(TAMANO_LLAVE);
        return generador.generateKeyPair();

    }

    // Cifrar datos con RSA

    public static byte[] cifrar(

        byte[] datos,
        PublicKey llavePublica

    ) throws GeneralSecurityException {

        if (datos == null || llavePublica == null ){

            throw new IllegalArgumentException(
                "Los datos y la llave publica no pueden ser nulos."
            );

        }

        Cipher cifrador = Cipher.getInstance(TRANSFORMACION);

        cifrador.init(

            Cipher.ENCRYPT_MODE,
            llavePublica,
            PARAMETROS_OAEP

        );

        //tamaño modulo RSA en bytes
        int tamanoBloqueRSA = obtenerTamanoBloque(llavePublica);

        // OAEP-SHA256 necesita reservar 2*32+ 2 bytes
        int tamanoBloqueOriginal = tamanoBloqueRSA - 2 * 32 -2;

        if(tamanoBloqueOriginal <= 0){
            throw new IllegalArgumentException(
                "La llave RSA es demasiado pequeña para OAEP-SHA256."
            );

        }

        ByteArrayOutputStream resultado = new ByteArrayOutputStream();

        //Dividir y cifrar datos.

        for (int posicion =0; posicion < datos.length;posicion += tamanoBloqueOriginal){
            int longitud = Math.min(tamanoBloqueOriginal, datos.length - posicion);

            byte[] bloque = Arrays.copyOfRange(datos, posicion, posicion + longitud);

            byte[] bloqueCifrado = cifrador.doFinal(bloque);

            resultado.write(bloqueCifrado, 0, bloqueCifrado.length);
        }

        return  resultado.toByteArray();

    }


    public static byte[] descifrar( byte[] datosCifrados, PrivateKey llavePrivada) throws GeneralSecurityException{

        if (datosCifrados == null || llavePrivada == null) {

            throw new IllegalArgumentException(
                " Los daros y la llave privada no pueden ser nulos."
            );
        }

        Cipher descifrador = Cipher.getInstance(TRANSFORMACION);

        descifrador.init(Cipher.DECRYPT_MODE, llavePrivada,PARAMETROS_OAEP);

        int tamanoBloqueRSA = obtenerTamanoBloque(llavePrivada);

        if(datosCifrados.length % tamanoBloqueRSA != 0) {
            throw new IllegalArgumentException("Los datos cifrados tienen una longitud inválida.");
        }

        ByteArrayOutputStream resultado = new ByteArrayOutputStream();

        //separar y descifrar los bloques.
        for (int posicion = 0; posicion < datosCifrados.length;posicion += tamanoBloqueRSA){

            byte[] bloque = Arrays.copyOfRange(datosCifrados, posicion, posicion + tamanoBloqueRSA);
            
            byte[] bloqueDescifrado = descifrador.doFinal(bloque);

            resultado.write(bloqueDescifrado, 0, bloqueDescifrado.length);
        }

        return resultado.toByteArray();

    }



    //Obtener tamaño vloque RSA


    private static int obtenerTamanoBloque(java.security.Key llave){

        if (!(llave instanceof RSAKey)){
            throw new IllegalArgumentException("La llave proporcionada no es una llave RSA.");
        }

        RSAKey llaveRSA = (RSAKey) llave;

        return (llaveRSA.getModulus().bitLength() + 7) / 8;

    }

    // Guardar llave publica

    public static void guardarLlavePublica(PublicKey llave, File destino) throws IOException{

        Files.write(destino.toPath(), llave.getEncoded());
    }

    // Guardar llave privada

    public static void guardarClavePrivada(PrivateKey llave, File destino) throws IOException{
        Files.write(destino.toPath(), llave.getEncoded());
    }


    public static PublicKey cargarLlavePublica(File archivo) throws Exception{

        byte[] datos = Files.readAllBytes(archivo.toPath());
        KeyFactory factory = KeyFactory.getInstance("RSA");

        return factory.generatePublic(new X509EncodedKeySpec(datos));
    }

    //Cargar llave privada

    public static PrivateKey cargarLlavePrivada(File archivo) throws Exception{

        byte[] datos = Files.readAllBytes(archivo.toPath());
        KeyFactory factory = KeyFactory.getInstance("RSA");

        return factory.generatePrivate(new PKCS8EncodedKeySpec(datos));

    }

}

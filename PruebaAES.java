
import java.util.Arrays;
import javax.crypto.SecretKey;

public class PruebaAES {

    public static void main(String[] args) {

        try {

            byte[] datosOriginales = {
                10, 20, 30, 40, 50, 60, 70, 80
            };

            // Crear contraseña y salt
            char[] contraseña = "MiClaveDePrueba2026".toCharArray();
            byte[] salt = AESManager.generarSalt();

            // Derivar la clave AES
            SecretKey clave = AESManager.generarClave(
                contraseña,
                salt
            );

            String[] modos = {"ECB", "CBC", "CFB"};

            for (String modo : modos) {

                byte[] iv = null;

                if (!modo.equals("ECB")) {
                    iv = AESManager.generarIV();
                }

                // Cifrar
                byte[] cifrados = AESManager.cifrar(
                    datosOriginales,
                    clave,
                    modo,
                    iv
                );

                // Descifrar
                byte[] recuperados = AESManager.descifrar(
                    cifrados,
                    clave,
                    modo,
                    iv
                );

                boolean correcto = Arrays.equals(
                    datosOriginales,
                    recuperados
                );

                System.out.println("Modo: " + modo);
                System.out.println(
                    "Cifrado correcto: " + correcto
                );
                System.out.println(
                    "Bytes originales: " + datosOriginales.length
                );
                System.out.println(
                    "Bytes cifrados: " + cifrados.length
                );
                System.out.println("--------------------------");
            }

            Arrays.fill(contraseña, '\0');

        } catch (Exception e) {

            System.out.println("Error: " + e.getMessage());
            e.printStackTrace();
        }
    }
}

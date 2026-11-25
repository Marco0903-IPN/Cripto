
import java.util.Arrays;
import javax.crypto.SecretKey;

public class PruebaClave {

    public static void main(String[] args) {

        try {

            char[] contraseña = "MiClaveDePrueba2026".toCharArray();

            // Crear salt
            byte[] salt = AESManager.generarSalt();

            // Derivar la primera clave
            SecretKey clave1 = AESManager.generarClave(
                contraseña,
                salt
            );

            // Derivar nuevamente la clave
            SecretKey clave2 = AESManager.generarClave(
                contraseña,
                salt
            );

            // Comparar las claves
            boolean iguales = Arrays.equals(
                clave1.getEncoded(),
                clave2.getEncoded()
            );

            System.out.println("Prueba de derivacion PBKDF2");
            System.out.println("----------------------------");
            System.out.println(
                "Longitud de salt: " + salt.length + " bytes"
            );
            System.out.println(
                "Longitud de clave: "
                + clave1.getEncoded().length * 8 + " bits"
            );
            System.out.println(
                "Las claves son iguales: " + iguales
            );

            // Limpiar la contraseña de prueba
            Arrays.fill(contraseña, '\0');

        } catch (Exception e) {

            System.out.println("Error: " + e.getMessage());
            e.printStackTrace();
        }
    }
}

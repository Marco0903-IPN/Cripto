
import java.awt.*;
import java.awt.image.BufferedImage;
import java.io.File;
import java.util.Arrays;
import javax.crypto.SecretKey;
import javax.swing.*;
import javax.swing.border.EmptyBorder;
import javax.swing.border.TitledBorder;
import javax.swing.filechooser.FileNameExtensionFilter;

public class Main extends JFrame {

    private JComboBox<String> algoritmoBox;
    private JComboBox<String> modoBox;

    private JLabel imagenLabel;
    private JLabel estadoLabel;
    private JLabel informacionLabel;

    private File imagenSeleccionada;
    private BufferedImage imagenActual;

    public Main() {
        setTitle("ImageCrypt - Cifrador de Imagenes");
        setSize(900, 700);
        setDefaultCloseOperation(JFrame.EXIT_ON_CLOSE);
        setLocationRelativeTo(null);
        setResizable(false);

        construirInterfaz();
    }

    // ==========================================
    // 1. CONSTRUIR INTERFAZ
    // ==========================================

    private void construirInterfaz() {

        JPanel principal = new JPanel(
                new BorderLayout(15, 15)
        );

        principal.setBorder(
                new EmptyBorder(20, 20, 20, 20)
        );

        JLabel titulo = new JLabel(
                "IMAGECRYPT - CIFRADOR DE IMAGENES",
                SwingConstants.CENTER
        );

        titulo.setFont(
                new Font("Arial", Font.BOLD, 23)
        );

        principal.add(titulo, BorderLayout.NORTH);

        JPanel contenido = new JPanel(
                new BorderLayout(15, 15)
        );

        // Panel de configuracion

        JPanel configuracion = new JPanel(
                new GridLayout(3, 2, 10, 10)
        );

        configuracion.setBorder(
                new TitledBorder("Configuracion del cifrado")
        );

        algoritmoBox = new JComboBox<>(
                new String[]{"AES", "DES", "HILL", "RSA"}
        );

        modoBox = new JComboBox<>(
                new String[]{"ECB", "CBC", "CFB"}
        );

        JButton seleccionarButton =
                new JButton("Seleccionar imagen");

        JButton cifrarButton =
                new JButton("Cifrar imagen");

        JButton descifrarButton =
                new JButton("Descifrar archivo");

        configuracion.add(new JLabel("Algoritmo:"));
        configuracion.add(algoritmoBox);

        configuracion.add(new JLabel("Modo de operacion:"));
        configuracion.add(modoBox);

        configuracion.add(seleccionarButton);
        configuracion.add(cifrarButton);

        // Panel de imagen

        JPanel panelImagen = new JPanel(
                new BorderLayout()
        );

        panelImagen.setBorder(
                new TitledBorder("Vista previa de la imagen")
        );

        imagenLabel = new JLabel(
                "Selecciona una imagen para comenzar",
                SwingConstants.CENTER
        );

        imagenLabel.setPreferredSize(
                new Dimension(600, 350)
        );

        panelImagen.add(
                imagenLabel,
                BorderLayout.CENTER
        );

        // Panel de informacion

        JPanel panelInformacion = new JPanel(
                new BorderLayout()
        );

        panelInformacion.setBorder(
                new TitledBorder("Informacion de la imagen")
        );

        informacionLabel = new JLabel(
                "<html>Sin imagen seleccionada</html>"
        );

        panelInformacion.add(
                informacionLabel,
                BorderLayout.CENTER
        );

        contenido.add(
                configuracion,
                BorderLayout.NORTH
        );

        contenido.add(
                panelImagen,
                BorderLayout.CENTER
        );

        contenido.add(
                panelInformacion,
                BorderLayout.SOUTH
        );

        principal.add(
                contenido,
                BorderLayout.CENTER
        );

        // Panel inferior

        JPanel inferior = new JPanel(
                new BorderLayout(10, 10)
        );

        estadoLabel = new JLabel(
                "Estado: Esperando..."
        );

        estadoLabel.setFont(
                new Font("Arial", Font.PLAIN, 13)
        );

        inferior.add(
                estadoLabel,
                BorderLayout.CENTER
        );

        inferior.add(
                descifrarButton,
                BorderLayout.EAST
        );

        principal.add(
                inferior,
                BorderLayout.SOUTH
        );

        add(principal);

        // Eventos de botones

        seleccionarButton.addActionListener(
                e -> seleccionarImagen()
        );

        cifrarButton.addActionListener(
                e -> cifrarImagen()
        );

        descifrarButton.addActionListener(
                e -> descifrarImagen()
        );

        algoritmoBox.addActionListener(e -> {

                String algoritmo =
                        algoritmoBox.getSelectedItem().toString();

                boolean esRSA = algoritmo.equals("RSA");

                modoBox.setEnabled(!esRSA);

                if (esRSA) {
                        modoBox.setSelectedItem("ECB");
                }
        });
    }

    // ==========================================
    // 2. SELECCIONAR IMAGEN
    // ==========================================

    private void seleccionarImagen() {

        JFileChooser selector = new JFileChooser();

        selector.setFileFilter(
                new FileNameExtensionFilter(
                        "Imagenes PNG, JPG y JPEG",
                        "png",
                        "jpg",
                        "jpeg"
                )
        );

        int resultado = selector.showOpenDialog(this);

        if (resultado == JFileChooser.APPROVE_OPTION) {

            try {

                imagenSeleccionada =
                        selector.getSelectedFile();

                imagenActual =
                        ImageManager.loadImage(
                                imagenSeleccionada
                        );

                informacionLabel.setText(
                        "<html><pre>"
                        + ImageManager.getImageInfo(imagenActual)
                        + "</pre></html>"
                );

                actualizarVistaPrevia();

                estadoLabel.setText(
                        "Estado: Imagen cargada correctamente"
                );

            } catch (Exception ex) {

                JOptionPane.showMessageDialog(
                        this,
                        "Error al cargar la imagen:\n"
                        + ex.getMessage(),
                        "Error",
                        JOptionPane.ERROR_MESSAGE
                );
            }
        }
    }

    // ==========================================
    // 3. ACTUALIZAR VISTA PREVIA
    // ==========================================

    private void actualizarVistaPrevia() {

        if (imagenActual == null) {
            return;
        }

        Image imagenEscalada =
                imagenActual.getScaledInstance(
                        550,
                        320,
                        Image.SCALE_SMOOTH
                );

        imagenLabel.setIcon(
                new ImageIcon(imagenEscalada)
        );

        imagenLabel.setText("");
    }

    // ==========================================
    // 4. CIFRAR IMAGEN
    // ==========================================

    private void cifrarImagen() {

        if (imagenActual == null) {

                JOptionPane.showMessageDialog(
                        this,
                        "Primero debes seleccionar una imagen."
                );

                return;
        }

        // Obtener el algoritmo seleccionado.
        String algoritmo =
                algoritmoBox.getSelectedItem().toString();

        // RSA utiliza un flujo independiente.
        if (algoritmo.equals("RSA")) {
                cifrarImagenRSA();
                return;
        }

        // AES, DES y HILL utilizan contraseña.
        JPasswordField campoPassword =
                new JPasswordField();

        int opcion = JOptionPane.showConfirmDialog(
                this,
                campoPassword,
                "Introduce la contraseña",
                JOptionPane.OK_CANCEL_OPTION
        );

        if (opcion != JOptionPane.OK_OPTION) {
                return;
        }

        char[] password =
                campoPassword.getPassword();

        if (password.length == 0) {

                JOptionPane.showMessageDialog(
                        this,
                        "La contraseña no puede estar vacia."
                );

                Arrays.fill(password, '\0');
                return;
        }

        String modo =
                modoBox.getSelectedItem().toString();
    

        JFileChooser selector = new JFileChooser();

        selector.setSelectedFile(
                new File("imagen_cifrada.icrypt")
        );

        selector.setFileFilter(
                new FileNameExtensionFilter(
                        "Archivo ImageCrypt",
                        "icrypt"
                )
        );

        int resultado = selector.showSaveDialog(this);

        if (resultado != JFileChooser.APPROVE_OPTION) {

            Arrays.fill(password, '\0');
            return;
        }

        File destino = selector.getSelectedFile();

        if (!destino.getName().toLowerCase().endsWith(".icrypt")) {

            destino = new File(
                    destino.getAbsolutePath() + ".icrypt"
            );
        }

        try {

            estadoLabel.setText(
                    "Estado: Cifrando imagen..."
            );

            // PASO 1: CONVERTIR IMAGEN A BYTES RGBA

            byte[] datosOriginales =
                    ImageManager.imageToBytes(
                            imagenActual
                    );

            // PASO 2: GENERAR SALT, CLAVES E IV

            byte[] salt =
                    AESManager.generarSalt();

            byte[] iv = null;

            byte[] datosCifrados = null;

            SecretKey claveHMAC = null;

            // ======================================
            // AES
            // ======================================

            if (algoritmo.equals("AES")) {

                AESManager.Claves claves =
                        AESManager.generarClaves(
                                password,
                                salt
                        );

                claveHMAC = claves.claveHMAC;

                if (!modo.equals("ECB")) {
                    iv = AESManager.generarIV();
                }

                datosCifrados = AESManager.cifrar(
                        datosOriginales,
                        claves.claveAES,
                        modo,
                        iv
                );

            }

            // ======================================
            // DES
            // ======================================

            else if (algoritmo.equals("DES")) {

                DESManager.Claves claves =
                        DESManager.generarClaves(
                                password,
                                salt
                        );

                claveHMAC = claves.claveHMAC;

                if (!modo.equals("ECB")) {
                    iv = DESManager.generarIV();
                }

                datosCifrados = DESManager.cifrar(
                        datosOriginales,
                        claves.claveDES,
                        modo,
                        iv
                );

            }

            // ======================================
            // HILL
            // ======================================

            else if (algoritmo.equals("HILL")) {

                HillManager.Claves claves =
                        HillManager.generarClaves(
                                password,
                                salt
                        );

                claveHMAC = claves.claveHMAC;

                if (!modo.equals("ECB")) {
                    iv = HillManager.generarIV();
                }

                // Se utiliza la matriz original para cifrar.

                datosCifrados = HillManager.cifrar(
                        datosOriginales,
                        claves.claveHill,
                        modo,
                        iv
                );
            }

            // PASO 3: GUARDAR ARCHIVO .ICRYPT CON HMAC

            CryptoFileManager.guardarArchivo(
                    destino,
                    algoritmo,
                    modo,
                    imagenActual.getWidth(),
                    imagenActual.getHeight(),
                    salt,
                    iv,
                    datosCifrados,
                    claveHMAC
            );

            // PASO 4: GENERAR IMAGEN PNG CIFRADA

            File imagenVisual =
                    generarImagenCifradaVisual(
                            datosCifrados,
                            imagenActual.getWidth(),
                            imagenActual.getHeight(),
                            destino
                    );

            estadoLabel.setText(
                    "Estado: Imagen cifrada correctamente"
            );

            JOptionPane.showMessageDialog(
                    this,
                    "Cifrado completado.\n\n"
                    + "Algoritmo: " + algoritmo + "\n"
                    + "Modo: " + modo + "\n"
                    + "Autenticacion: HMAC-SHA-256\n"
                    + "Bytes originales: "
                    + datosOriginales.length + "\n"
                    + "Bytes cifrados: "
                    + datosCifrados.length + "\n\n"
                    + "Archivo de cifrado: "
                    + destino.getName() + "\n"
                    + "Imagen visual: "
                    + imagenVisual.getName(),
                    "ImageCrypt",
                    JOptionPane.INFORMATION_MESSAGE
            );

        } catch (Exception ex) {

            estadoLabel.setText(
                    "Estado: Error al cifrar"
            );

            JOptionPane.showMessageDialog(
                    this,
                    "Error al cifrar la imagen:\n"
                    + ex.getMessage(),
                    "Error",
                    JOptionPane.ERROR_MESSAGE
            );

            ex.printStackTrace();

        } finally {

            Arrays.fill(password, '\0');
        }
    }

    //Cifrar imagen con RSA

    private void cifrarImagenRSA() {

        JFileChooser selector = new JFileChooser();

        selector.setSelectedFile(
                new File("imagen_cifrada_RSA.icrypt")
        );

        int resultado = selector.showSaveDialog(this);

        if (resultado != JFileChooser.APPROVE_OPTION) {
                return;
        }

        File destino = selector.getSelectedFile();

        if (!destino.getName().toLowerCase().endsWith(".icrypt")) {
                destino = new File(destino.getAbsolutePath() + ".icrypt");
        }

        try {

                estadoLabel.setText("Estado: Cifrando con RSA...");

                // PASO 1: Convertir imagen a bytes.
                byte[] datosOriginales =
                        ImageManager.imageToBytes(imagenActual);

                // PASO 2: Generar par de claves RSA.
                java.security.KeyPair claves =
                        RSAManager.generarLlaves();

                // PASO 3: Cifrar directamente con RSA.
                byte[] datosCifrados =
                        RSAManager.cifrar(
                                datosOriginales,
                                claves.getPublic()
                        );

                // PASO 4: Guardar archivo .icrypt.
                CryptoFileManager.guardarArchivoRSA(
                        destino,
                        imagenActual.getWidth(),
                        imagenActual.getHeight(),
                        datosCifrados
                );

                // PASO 5: Guardar las claves.

                String nombre = destino.getName();

                nombre = nombre.substring(0, nombre.lastIndexOf('.'));

                File directorio =
                        destino.getAbsoluteFile().getParentFile();

                File archivoPublica = new File(
                        directorio,
                        nombre + "_publica.key"
                );

                File archivoPrivada = new File(
                        directorio,
                        nombre + "_privada.key"
                );

                RSAManager.guardarLlavePublica(
                        claves.getPublic(),
                        archivoPublica
                );

                RSAManager.guardarClavePrivada(
                        claves.getPrivate(),
                        archivoPrivada
                );

                // PASO 6: Generar representación visual RSA.

                File imagenVisual =
                        generarImagenCifradaVisualRSA(
                                datosCifrados,
                                imagenActual.getWidth(),
                                destino
                        );

                // PASO 7: Mostrar resultado.

                estadoLabel.setText(
                        "Estado: Cifrado RSA completado"
                );

                JOptionPane.showMessageDialog(
                        this,
                        "Cifrado RSA completado.\n\n"
                        + "Algoritmo: RSA-2048\n"
                        + "Padding: OAEP-SHA256\n"
                        + "Bytes originales: " + datosOriginales.length + "\n"
                        + "Bytes cifrados: " + datosCifrados.length + "\n\n"
                        + "Archivo: " + destino.getName() + "\n"
                        + "Clave pública: " + archivoPublica.getName() + "\n"
                        + "Clave privada: " + archivoPrivada.getName() + "\n"
                        + "Imagen visual: " + imagenVisual.getName(),
                        "ImageCrypt - RSA",
                        JOptionPane.INFORMATION_MESSAGE
                );

        } catch (Exception ex) {

                estadoLabel.setText("Estado: Error al cifrar RSA");

                JOptionPane.showMessageDialog(
                        this,
                        "Error RSA:\n" + ex.getMessage(),
                        "Error",
                        JOptionPane.ERROR_MESSAGE
                );

                ex.printStackTrace();
        }
        }
    

    // ==========================================
    // 5. GENERAR IMAGEN PNG CIFRADA
    // ==========================================

    private File generarImagenCifradaVisual(
            byte[] datosCifrados,
            int ancho,
            int alto,
            File archivoCrypt
    ) throws Exception {

        long longitudEsperada =
                (long) ancho * alto * 4;

        if (longitudEsperada > Integer.MAX_VALUE) {

            throw new IllegalArgumentException(
                    "La imagen es demasiado grande."
            );
        }

        int longitudVisual =
                (int) longitudEsperada;

        if (datosCifrados.length < longitudVisual) {

            throw new IllegalArgumentException(
                    "No hay suficientes bytes cifrados "
                    + "para generar la imagen visual."
            );
        }

        byte[] datosVisuales =
                Arrays.copyOf(
                        datosCifrados,
                        longitudVisual
                );

        BufferedImage imagenCifrada =
                ImageManager.bytesToImage(
                        datosVisuales,
                        ancho,
                        alto
                );

        String nombre =
                archivoCrypt.getName();

        int punto =
                nombre.lastIndexOf('.');

        if (punto > 0) {
            nombre = nombre.substring(0, punto);
        }

        File directorio =
                archivoCrypt.getAbsoluteFile()
                        .getParentFile();

        File destinoPNG = new File(
                directorio,
                nombre + "_visual.png"
        );

        ImageManager.saveImage(
                imagenCifrada,
                destinoPNG
        );

        return destinoPNG;
    }

    
        // GENERAR REPRESENTACION VISUAL RSA


        private File generarImagenCifradaVisualRSA(
                byte[] datosCifrados,
                int anchoOriginal,
                File archivoCrypt
        ) throws Exception {

        if (datosCifrados == null || datosCifrados.length == 0) {
                throw new IllegalArgumentException(
                        "No existen datos cifrados para representar."
                );
        }

        if (anchoOriginal <= 0) {
                throw new IllegalArgumentException(
                        "El ancho de la imagen no es válido."
                );
        }

        // Cada pixel utilizará 3 bytes:
        // Rojo, verde y azul.

        long cantidadPixeles =
                (datosCifrados.length + 2L) / 3L;

        // Mantener el ancho de la imagen original.
        int ancho = anchoOriginal;

        // Calcular la altura necesaria.
        long altoCalculado =
                (cantidadPixeles + ancho - 1) / ancho;

        if (altoCalculado > Integer.MAX_VALUE) {
                throw new IllegalArgumentException(
                        "La imagen visual RSA es demasiado grande."
                );
        }

        int alto = (int) altoCalculado;

        // Comprobar el tamaño del arreglo RGBA.
        long longitudRGBA =
                (long) ancho * alto * 4;

        if (longitudRGBA > Integer.MAX_VALUE) {
                throw new IllegalArgumentException(
                        "La imagen visual RSA supera el tamaño permitido."
                );
        }

        // Crear arreglo RGBA.
        byte[] datosVisuales =
                new byte[(int) longitudRGBA];

        int posicion = 0;

        // Convertir los bytes cifrados en píxeles.
        for (int i = 0; i < ancho * alto; i++) {

                int indice = i * 4;

                // Canal rojo.
                if (posicion < datosCifrados.length) {
                datosVisuales[indice] = datosCifrados[posicion++];
                }

                // Canal verde.
                if (posicion < datosCifrados.length) {
                datosVisuales[indice + 1] = datosCifrados[posicion++];
                }

                // Canal azul.
                if (posicion < datosCifrados.length) {
                datosVisuales[indice + 2] = datosCifrados[posicion++];
                }

                // Canal alfa: completamente opaco.
                datosVisuales[indice + 3] = (byte) 255;
        }

        // Construir imagen.
        BufferedImage imagenCifrada =
                ImageManager.bytesToImage(
                        datosVisuales,
                        ancho,
                        alto
                );

        // Obtener nombre del archivo.
        String nombre = archivoCrypt.getName();

        int punto = nombre.lastIndexOf('.');

        if (punto > 0) {
                nombre = nombre.substring(0, punto);
        }

        File directorio =
                archivoCrypt.getAbsoluteFile().getParentFile();

        // Crear archivo PNG.
        File destinoPNG = new File(
                directorio,
                nombre + "_visual.png"
        );

        ImageManager.saveImage(
                imagenCifrada,
                destinoPNG
        );

        return destinoPNG;
        }

    // ==========================================
    // 6. DESCIFRAR IMAGEN
    // ==========================================

    private void descifrarImagen() {

        JFileChooser selector = new JFileChooser();

        selector.setFileFilter(
                new FileNameExtensionFilter(
                        "Archivos ImageCrypt",
                        "icrypt"
                )
        );

        int resultado =
                selector.showOpenDialog(this);

        if (resultado != JFileChooser.APPROVE_OPTION) {
            return;
        }

        File archivo =
                selector.getSelectedFile();
        try{
                //leer archivo cifrado
                CryptoFileManager.DatosCifrados datos = CryptoFileManager.leerArchivo(archivo);

                //identificar algoritmo
                String algoritmo = datos.algoritmo;

                //si RSA, descifrado independiente.
                if (algoritmo.equals("RSA")) {
                        descifrarImagenRSA(datos);
                        return;
                }
        } catch (Exception ex){
                JOptionPane.showMessageDialog(this, "Error al leer el archivo:\n"+ ex.getMessage(),"Error",JOptionPane.ERROR_MESSAGE);

                return;
        }

        //AES, DES o HILL, solicita contraseña

        JPasswordField campoPassword =
                new JPasswordField();

        int opcion = JOptionPane.showConfirmDialog(
                this,
                campoPassword,
                "Introduce la contraseña",
                JOptionPane.OK_CANCEL_OPTION
        );

        if (opcion != JOptionPane.OK_OPTION) {
            return;
        }

        char[] password =
                campoPassword.getPassword();

        if (password.length == 0) {

            JOptionPane.showMessageDialog(
                    this,
                    "La contraseña no puede estar vacia."
            );

            Arrays.fill(password, '\0');
            return;
        }

        try {

            estadoLabel.setText(
                    "Estado: Descifrando imagen..."
            );

            // PASO 1: LEER ARCHIVO

            CryptoFileManager.DatosCifrados datos =
                    CryptoFileManager.leerArchivo(
                            archivo
                    );

            String algoritmo = datos.algoritmo;
            String modo = datos.modo;

            byte[] datosDescifrados = null;

            // ======================================
            // AES
            // ======================================

            if (algoritmo.equals("AES")) {

                AESManager.Claves claves =
                        AESManager.generarClaves(
                                password,
                                datos.salt
                        );

                // VERIFICAR HMAC

                if (!AESManager.verificarHMAC(
                        datos.contenidoAutenticado,
                        claves.claveHMAC,
                        datos.hmac
                )) {

                    throw new SecurityException(
                            "La autenticacion HMAC fallo. "
                            + "La contraseña puede ser incorrecta "
                            + "o el archivo fue modificado."
                    );
                }

                datosDescifrados =
                        AESManager.descifrar(
                                datos.datos,
                                claves.claveAES,
                                modo,
                                datos.iv
                        );

            }

            // ======================================
            // DES
            // ======================================

            else if (algoritmo.equals("DES")) {

                DESManager.Claves claves =
                        DESManager.generarClaves(
                                password,
                                datos.salt
                        );

                if (!DESManager.verificarHMAC(
                        datos.contenidoAutenticado,
                        claves.claveHMAC,
                        datos.hmac
                )) {

                    throw new SecurityException(
                            "La autenticacion HMAC fallo. "
                            + "La contraseña puede ser incorrecta "
                            + "o el archivo fue modificado."
                    );
                }

                datosDescifrados =
                        DESManager.descifrar(
                                datos.datos,
                                claves.claveDES,
                                modo,
                                datos.iv
                        );

            }

            // ======================================
            // HILL
            // ======================================

            else if (algoritmo.equals("HILL")) {

                HillManager.Claves claves =
                        HillManager.generarClaves(
                                password,
                                datos.salt
                        );

                // VERIFICAR HMAC

                if (!HillManager.verificarHMAC(
                        datos.contenidoAutenticado,
                        claves.claveHMAC,
                        datos.hmac
                )) {

                    throw new SecurityException(
                            "La autenticacion HMAC fallo. "
                            + "La contraseña puede ser incorrecta "
                            + "o el archivo fue modificado."
                    );
                }

                // Seleccionar la matriz correspondiente.

                int[][] matrizDescifrado;

                if (modo.equals("CFB")) {

                    // CFB utiliza la matriz original.

                    matrizDescifrado =
                            claves.claveHill;

                } else {

                    // ECB y CBC utilizan la matriz inversa.

                    matrizDescifrado =
                            claves.inversaHill;
                }

                datosDescifrados =
                        HillManager.descifrar(
                                datos.datos,
                                matrizDescifrado,
                                modo,
                                datos.iv
                        );

            } else {

                throw new IllegalArgumentException(
                        "Algoritmo no reconocido: "
                        + algoritmo
                );
            }

            // PASO FINAL: RECONSTRUIR IMAGEN

            guardarImagenRecuperada(
                    datosDescifrados,
                    datos.ancho,
                    datos.alto
            );

            estadoLabel.setText(
                    "Estado: Imagen descifrada correctamente"
            );

        } catch (Exception ex) {

            estadoLabel.setText(
                    "Estado: Error al descifrar"
            );

            JOptionPane.showMessageDialog(
                    this,
                    "Error al descifrar:\n"
                    + ex.getMessage(),
                    "Error",
                    JOptionPane.ERROR_MESSAGE
            );

            ex.printStackTrace();

        } finally {

            Arrays.fill(password, '\0');
        }
    }

    
    // Descifrar imagen con RSA
// ==========================================
// DESCIFRAR IMAGEN CON RSA
// ==========================================

        private void descifrarImagenRSA(
                CryptoFileManager.DatosCifrados datos
        ) {

        JFileChooser selector = new JFileChooser();

        selector.setDialogTitle(
                "Selecciona la clave privada RSA"
        );

        selector.setFileFilter(
                new FileNameExtensionFilter(
                        "Clave privada RSA",
                        "key"
                )
        );

        int resultado = selector.showOpenDialog(this);

        if (resultado != JFileChooser.APPROVE_OPTION) {
                return;
        }

        File archivoClavePrivada =
                selector.getSelectedFile();

        try {

                estadoLabel.setText(
                        "Estado: Descifrando imagen con RSA..."
                );

                // Cargar la clave privada.
                java.security.PrivateKey llavePrivada =
                        RSAManager.cargarLlavePrivada(
                                archivoClavePrivada
                        );

                // Verificar la integridad del archivo mediante SHA-256.
                byte[] hashCalculado =
                        java.security.MessageDigest
                                .getInstance("SHA-256")
                                .digest(datos.contenidoAutenticado);

                if (!java.security.MessageDigest.isEqual(
                        hashCalculado,
                        datos.hmac
                )) {

                throw new SecurityException(
                        "La integridad del archivo RSA no pudo verificarse."
                );
                }

                // Descifrar los datos.
                byte[] datosDescifrados =
                        RSAManager.descifrar(
                                datos.datos,
                                llavePrivada
                        );

                // Reconstruir y guardar la imagen.
                guardarImagenRecuperada(
                        datosDescifrados,
                        datos.ancho,
                        datos.alto
                );

                estadoLabel.setText(
                        "Estado: Imagen descifrada correctamente con RSA"
                );

        } catch (Exception ex) {

                estadoLabel.setText(
                        "Estado: Error al descifrar con RSA"
                );

                JOptionPane.showMessageDialog(
                        this,
                        "Error al descifrar con RSA:\n"
                        + ex.getMessage(),
                        "Error RSA",
                        JOptionPane.ERROR_MESSAGE
                );

                ex.printStackTrace();
        }
        }



    // ==========================================
    // 7. GUARDAR IMAGEN RECUPERADA
    // ==========================================

    private void guardarImagenRecuperada(
            byte[] datos,
            int ancho,
            int alto
    ) throws Exception {

        long longitudEsperada =
                (long) ancho * alto * 4;

        if (longitudEsperada != datos.length) {

            throw new IllegalArgumentException(
                    "La cantidad de bytes recuperados "
                    + "no coincide con las dimensiones "
                    + "de la imagen.\n"
                    + "Bytes esperados: "
                    + longitudEsperada + "\n"
                    + "Bytes recuperados: "
                    + datos.length
            );
        }

        BufferedImage imagenRecuperada =
                ImageManager.bytesToImage(
                        datos,
                        ancho,
                        alto
                );

        JFileChooser selector =
                new JFileChooser();

        selector.setSelectedFile(
                new File("imagen_descifrada.png")
        );

        selector.setFileFilter(
                new FileNameExtensionFilter(
                        "Imagen PNG",
                        "png"
                )
        );

        int resultado =
                selector.showSaveDialog(this);

        if (resultado == JFileChooser.APPROVE_OPTION) {

            File destino =
                    selector.getSelectedFile();

            if (!destino.getName()
                    .toLowerCase()
                    .endsWith(".png")) {

                destino = new File(
                        destino.getAbsolutePath() + ".png"
                );
            }

            ImageManager.saveImage(
                    imagenRecuperada,
                    destino
            );

            JOptionPane.showMessageDialog(
                    this,
                    "Imagen recuperada correctamente:\n"
                    + destino.getAbsolutePath(),
                    "Descifrado completado",
                    JOptionPane.INFORMATION_MESSAGE
            );

        } else {

            estadoLabel.setText(
                    "Estado: Descifrado completado, "
                    + "pero no se guardo la imagen"
            );
        }
    }

    // ==========================================
    // 8. METODO PRINCIPAL
    // ==========================================

    public static void main(String[] args) {

        SwingUtilities.invokeLater(() -> {

            Main ventana = new Main();

            ventana.setVisible(true);
        });
    }
}

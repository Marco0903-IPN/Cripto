
import java.awt.*;
import java.awt.image.BufferedImage;
import java.io.File;
import java.util.Arrays;
import javax.crypto.SecretKey;
import javax.swing.*;
import javax.swing.border.EmptyBorder;
import javax.swing.filechooser.FileNameExtensionFilter;

public class Main extends JFrame {

    // ==========================================
    // 1. VARIABLES Y COMPONENTES
    // ==========================================

    private JComboBox<String> algoritmoBox;
    private JComboBox<String> modoBox;

    private JLabel archivoLabel;
    private JLabel estadoLabel;
    private JLabel imagenPlaceholder;

    private File imagenSeleccionada;
    private BufferedImage imagenActual;

    // ==========================================
    // 2. CONSTRUCTOR
    // ==========================================

    public Main() {

        setTitle("ImageCrypt - Cifrador de Imagenes");
        setSize(900, 700);
        setMinimumSize(new Dimension(900, 700));
        setLocationRelativeTo(null);
        setResizable(false);

        construirInterfaz();
    }

    // ==========================================
    // 3. CONSTRUIR INTERFAZ
    // ==========================================

    private void construirInterfaz() {

        setLayout(new BorderLayout());

        // ---------- ENCABEZADO ----------

        JPanel encabezado = new JPanel();

        encabezado.setBackground(new Color(25, 35, 55));
        encabezado.setPreferredSize(new Dimension(850, 90));
        encabezado.setLayout(new GridLayout(2, 1));

        JLabel titulo = new JLabel(
            "IMAGECRYPT",
            SwingConstants.CENTER
        );

        titulo.setForeground(Color.WHITE);
        titulo.setFont(new Font("Arial", Font.BOLD, 27));

        JLabel subtitulo = new JLabel(
            "Cifrador de imagenes por bloques",
            SwingConstants.CENTER
        );

        subtitulo.setForeground(new Color(180, 195, 215));
        subtitulo.setFont(new Font("Arial", Font.PLAIN, 14));

        encabezado.add(titulo);
        encabezado.add(subtitulo);

        add(encabezado, BorderLayout.NORTH);

        // ---------- PANEL CENTRAL ----------

        JPanel contenido = new JPanel(
            new GridLayout(1, 2, 20, 0)
        );

        contenido.setBackground(new Color(240, 243, 248));

        contenido.setBorder(
            new EmptyBorder(25, 25, 25, 25)
        );

        // ---------- PANEL CONFIGURACION ----------

        JPanel configuracion = new JPanel();

        configuracion.setLayout(
            new BoxLayout(configuracion, BoxLayout.Y_AXIS)
        );

        configuracion.setBackground(Color.WHITE);

        configuracion.setBorder(
            new EmptyBorder(20, 20, 20, 20)
        );

        JLabel configuracionTitulo = new JLabel(
            "Configuracion"
        );

        configuracionTitulo.setFont(
            new Font("Arial", Font.BOLD, 20)
        );

        configuracion.add(configuracionTitulo);

        configuracion.add(Box.createVerticalStrut(25));

        // ---------- SELECTOR DE ALGORITMO ----------

        JLabel algoritmoLabel = new JLabel(
            "Algoritmo criptografico:"
        );

        algoritmoBox = new JComboBox<>(
            new String[]{"AES", "DES", "HILL"}
        );

        algoritmoBox.setMaximumSize(
            new Dimension(Integer.MAX_VALUE, 35)
        );

        configuracion.add(algoritmoLabel);
        configuracion.add(Box.createVerticalStrut(8));
        configuracion.add(algoritmoBox);

        configuracion.add(Box.createVerticalStrut(25));

        // ---------- SELECTOR DE MODO ----------

        JLabel modoLabel = new JLabel(
            "Modo de operacion:"
        );

        modoBox = new JComboBox<>(
            new String[]{"ECB", "CBC", "CFB"}
        );

        modoBox.setMaximumSize(
            new Dimension(Integer.MAX_VALUE, 35)
        );

        configuracion.add(modoLabel);
        configuracion.add(Box.createVerticalStrut(8));
        configuracion.add(modoBox);

        configuracion.add(Box.createVerticalStrut(30));

        // ---------- BOTON SELECCIONAR IMAGEN ----------

        JButton seleccionarBtn = new JButton(
            "Seleccionar imagen"
        );

        seleccionarBtn.setMaximumSize(
            new Dimension(Integer.MAX_VALUE, 40)
        );

        seleccionarBtn.addActionListener(
            e -> seleccionarImagen()
        );

        configuracion.add(seleccionarBtn);

        configuracion.add(Box.createVerticalStrut(15));

        archivoLabel = new JLabel(
            "Ninguna imagen seleccionada"
        );

        archivoLabel.setFont(
            new Font("Arial", Font.PLAIN, 12)
        );

        configuracion.add(archivoLabel);

        configuracion.add(Box.createVerticalStrut(25));

        // ---------- BOTONES CIFRAR Y DESCIFRAR ----------

        JButton cifrarBtn = new JButton(
            "CIFRAR IMAGEN"
        );

        JButton descifrarBtn = new JButton(
            "DESCIFRAR IMAGEN"
        );

        cifrarBtn.setBackground(new Color(45, 110, 190));
        cifrarBtn.setForeground(Color.WHITE);
        cifrarBtn.setFocusPainted(false);

        descifrarBtn.setBackground(new Color(35, 145, 115));
        descifrarBtn.setForeground(Color.WHITE);
        descifrarBtn.setFocusPainted(false);

        cifrarBtn.setMaximumSize(
            new Dimension(Integer.MAX_VALUE, 40)
        );

        descifrarBtn.setMaximumSize(
            new Dimension(Integer.MAX_VALUE, 40)
        );

        cifrarBtn.addActionListener(
            e -> cifrarImagen()
        );

        descifrarBtn.addActionListener(
            e -> descifrarImagen()
        );

        configuracion.add(cifrarBtn);
        configuracion.add(Box.createVerticalStrut(10));
        configuracion.add(descifrarBtn);

        // ---------- PANEL VISTA PREVIA ----------

        JPanel vistaPrevia = new JPanel(
            new BorderLayout()
        );

        vistaPrevia.setBackground(Color.WHITE);

        vistaPrevia.setBorder(
            new EmptyBorder(20, 20, 20, 20)
        );

        JLabel vistaTitulo = new JLabel(
            "Vista previa de imagen",
            SwingConstants.CENTER
        );

        vistaTitulo.setFont(
            new Font("Arial", Font.BOLD, 18)
        );

        imagenPlaceholder = new JLabel(
            "<html><center>La imagen seleccionada<br>"
            + "aparecera aqui<br><br>"
            + "Formatos: PNG / JPG / JPEG</center></html>",
            SwingConstants.CENTER
        );

        imagenPlaceholder.setForeground(Color.GRAY);

        imagenPlaceholder.setFont(
            new Font("Arial", Font.PLAIN, 15)
        );

        vistaPrevia.add(vistaTitulo, BorderLayout.NORTH);
        vistaPrevia.add(imagenPlaceholder, BorderLayout.CENTER);

        // ---------- AGREGAR PANELES ----------

        contenido.add(configuracion);
        contenido.add(vistaPrevia);

        add(contenido, BorderLayout.CENTER);

        // ---------- BARRA DE ESTADO ----------

        estadoLabel = new JLabel(
            "Estado: Aplicacion iniciada correctamente"
        );

        estadoLabel.setBorder(
            new EmptyBorder(10, 20, 10, 20)
        );

        estadoLabel.setBackground(new Color(25, 35, 55));
        estadoLabel.setForeground(Color.WHITE);
        estadoLabel.setOpaque(true);

        add(estadoLabel, BorderLayout.SOUTH);
    }

    // ==========================================
    // 4. SELECCIONAR IMAGEN
    // ==========================================

    private void seleccionarImagen() {

        JFileChooser selector = new JFileChooser();

        selector.setDialogTitle("Seleccionar imagen");

        FileNameExtensionFilter filtro =
            new FileNameExtensionFilter(
                "Imagenes PNG y JPG",
                "png", "jpg", "jpeg"
            );

        selector.setFileFilter(filtro);

        int resultado = selector.showOpenDialog(this);

        if (resultado == JFileChooser.APPROVE_OPTION) {

            try {

                File archivo = selector.getSelectedFile();

                BufferedImage nuevaImagen =
                    ImageManager.loadImage(archivo);

                imagenSeleccionada = archivo;
                imagenActual = nuevaImagen;

                byte[] datos =
                    ImageManager.imageToBytes(imagenActual);

                archivoLabel.setText(
                    "Archivo: " + imagenSeleccionada.getName()
                );

                actualizarVistaPrevia(imagenActual);

                estadoLabel.setText(
                    "Estado: Imagen cargada correctamente"
                );

                JOptionPane.showMessageDialog(
                    this,
                    "Imagen cargada correctamente.\n\n"
                    + ImageManager.getImageInfo(imagenActual)
                    + "\n\nBytes generados: " + datos.length,
                    "Informacion de imagen",
                    JOptionPane.INFORMATION_MESSAGE
                );

            } catch (Exception ex) {

                JOptionPane.showMessageDialog(
                    this,
                    "Error al cargar la imagen:\n"
                    + ex.getMessage(),
                    "Error",
                    JOptionPane.ERROR_MESSAGE
                );

                estadoLabel.setText(
                    "Estado: Error al procesar imagen"
                );
            }
        }
    }

    // ==========================================
    // 5. CIFRADO AES
    // ==========================================

    private void cifrarImagen() {

        if (imagenActual == null) {

            JOptionPane.showMessageDialog(
                this,
                "Primero debes seleccionar una imagen.",
                "Aviso",
                JOptionPane.WARNING_MESSAGE
            );

            return;
        }

        String algoritmo =
            (String) algoritmoBox.getSelectedItem();

        String modo =
            (String) modoBox.getSelectedItem();

        // Por ahora solo AES esta implementado

        if (!"AES".equals(algoritmo)) {

            JOptionPane.showMessageDialog(
                this,
                "Por ahora solamente esta implementado AES.",
                "Algoritmo no disponible",
                JOptionPane.INFORMATION_MESSAGE
            );

            return;
        }

        // Solicitar contraseña

        JPasswordField campoPassword =
            new JPasswordField(20);

        int opcion = JOptionPane.showConfirmDialog(
            this,
            campoPassword,
            "Introduce la contraseña para cifrar",
            JOptionPane.OK_CANCEL_OPTION,
            JOptionPane.PLAIN_MESSAGE
        );

        if (opcion != JOptionPane.OK_OPTION) {
            return;
        }

        char[] contraseña = campoPassword.getPassword();

        if (contraseña.length == 0) {

            JOptionPane.showMessageDialog(
                this,
                "La contraseña no puede estar vacia."
            );

            Arrays.fill(contraseña, '\0');
            return;
        }

        // Seleccionar destino

        JFileChooser selector = new JFileChooser();

        selector.setDialogTitle("Guardar imagen cifrada");

        selector.setSelectedFile(
            new File("imagen_cifrada.icrypt")
        );

        int resultado = selector.showSaveDialog(this);

        if (resultado != JFileChooser.APPROVE_OPTION) {

            Arrays.fill(contraseña, '\0');
            return;
        }

        File destino = selector.getSelectedFile();

        if (!destino.getName().toLowerCase().endsWith(".icrypt")) {

            destino = new File(
                destino.getAbsolutePath() + ".icrypt"
            );
        }

        try {

            // PASO 1: Convertir imagen a bytes

            byte[] datosOriginales =
                ImageManager.imageToBytes(imagenActual);

            // PASO 2: Generar salt

            byte[] salt = AESManager.generarSalt();

            // PASO 3: Generar clave AES

            SecretKey clave = AESManager.generarClave(
                contraseña,
                salt
            );

            // PASO 4: Generar IV

            byte[] iv = modo.equals("ECB")
                ? null
                : AESManager.generarIV();

            // PASO 5: Cifrar

            byte[] datosCifrados = AESManager.cifrar(
                datosOriginales,
                clave,
                modo,
                iv
            );

            // PASO 6: Guardar archivo .icrypt

            CryptoFileManager.guardarArchivo(
                destino,
                modo,
                imagenActual.getWidth(),
                imagenActual.getHeight(),
                salt,
                iv,
                datosCifrados
            );

            estadoLabel.setText(
                "Estado: Imagen cifrada correctamente"
            );

            JOptionPane.showMessageDialog(
                this,
                "Cifrado completado.\n\n"
                + "Algoritmo: AES\n"
                + "Modo: " + modo + "\n"
                + "Bytes originales: " + datosOriginales.length + "\n"
                + "Bytes cifrados: " + datosCifrados.length + "\n\n"
                + "Archivo: " + destino.getName(),
                "ImageCrypt",
                JOptionPane.INFORMATION_MESSAGE
            );

        } catch (Exception ex) {

            JOptionPane.showMessageDialog(
                this,
                "Error al cifrar:\n" + ex.getMessage(),
                "Error",
                JOptionPane.ERROR_MESSAGE
            );

            estadoLabel.setText(
                "Estado: Error al cifrar"
            );

        } finally {

            Arrays.fill(contraseña, '\0');
        }
    }

    // ==========================================
    // 6. DESCIFRADO AES
    // ==========================================

    private void descifrarImagen() {

        // Seleccionar archivo .icrypt

        JFileChooser selector = new JFileChooser();

        selector.setDialogTitle(
            "Seleccionar archivo ImageCrypt"
        );

        selector.setFileFilter(
            new FileNameExtensionFilter(
                "Archivos ImageCrypt",
                "icrypt"
            )
        );

        int resultado = selector.showOpenDialog(this);

        if (resultado != JFileChooser.APPROVE_OPTION) {
            return;
        }

        File archivoCifrado = selector.getSelectedFile();

        // Solicitar contraseña

        JPasswordField campoPassword =
            new JPasswordField(20);

        int opcion = JOptionPane.showConfirmDialog(
            this,
            campoPassword,
            "Introduce la contraseña para descifrar",
            JOptionPane.OK_CANCEL_OPTION,
            JOptionPane.PLAIN_MESSAGE
        );

        if (opcion != JOptionPane.OK_OPTION) {
            return;
        }

        char[] contraseña = campoPassword.getPassword();

        if (contraseña.length == 0) {

            JOptionPane.showMessageDialog(
                this,
                "Debes introducir una contraseña."
            );

            Arrays.fill(contraseña, '\0');
            return;
        }

        try {

            // PASO 1: Leer archivo .icrypt

            CryptoFileManager.DatosCifrados archivo =
                CryptoFileManager.leerArchivo(archivoCifrado);

            // PASO 2: Verificar algoritmo

            if (!archivo.algoritmo.equals("AES")) {

                throw new Exception(
                    "El archivo no utiliza AES."
                );
            }

            // PASO 3: Recuperar clave usando salt

            SecretKey clave = AESManager.generarClave(
                contraseña,
                archivo.salt
            );

            // PASO 4: Descifrar datos

            byte[] datosOriginales = AESManager.descifrar(
                archivo.datos,
                clave,
                archivo.modo,
                archivo.iv
            );

            // PASO 5: Reconstruir imagen

            BufferedImage imagenRecuperada =
                ImageManager.bytesToImage(
                    datosOriginales,
                    archivo.ancho,
                    archivo.alto
                );

            // PASO 6: Seleccionar destino

            JFileChooser guardar = new JFileChooser();

            guardar.setDialogTitle(
                "Guardar imagen recuperada"
            );

            guardar.setSelectedFile(
                new File("imagen_descifrada.png")
            );

            int opcionGuardar = guardar.showSaveDialog(this);

            if (opcionGuardar != JFileChooser.APPROVE_OPTION) {
                return;
            }

            File destino = guardar.getSelectedFile();

            if (!destino.getName().toLowerCase().endsWith(".png")) {

                destino = new File(
                    destino.getAbsolutePath() + ".png"
                );
            }

            // PASO 7: Guardar imagen

            ImageManager.saveImage(
                imagenRecuperada,
                destino
            );

            // PASO 8: Actualizar interfaz

            imagenActual = imagenRecuperada;
            imagenSeleccionada = destino;

            actualizarVistaPrevia(imagenRecuperada);

            archivoLabel.setText(
                "Archivo: " + destino.getName()
            );

            // Actualizar selectores

            algoritmoBox.setSelectedItem("AES");
            modoBox.setSelectedItem(archivo.modo);

            estadoLabel.setText(
                "Estado: Imagen recuperada correctamente"
            );

            JOptionPane.showMessageDialog(
                this,
                "Descifrado completado.\n\n"
                + "Algoritmo: AES\n"
                + "Modo: " + archivo.modo + "\n"
                + "Dimensiones: " + archivo.ancho
                + " x " + archivo.alto + "\n\n"
                + "Imagen guardada: " + destino.getName(),
                "ImageCrypt",
                JOptionPane.INFORMATION_MESSAGE
            );

        } catch (Exception ex) {

            JOptionPane.showMessageDialog(
                this,
                "No se pudo descifrar el archivo:\n"
                + ex.getMessage(),
                "Error",
                JOptionPane.ERROR_MESSAGE
            );

            estadoLabel.setText(
                "Estado: Error durante el descifrado"
            );

        } finally {

            Arrays.fill(contraseña, '\0');
        }
    }

    // ==========================================
    // 7. ACTUALIZAR VISTA PREVIA
    // ==========================================

    private void actualizarVistaPrevia(
        BufferedImage imagen
    ) {

        Image imagenEscalada = imagen.getScaledInstance(
            300,
            300,
            Image.SCALE_SMOOTH
        );

        imagenPlaceholder.setIcon(
            new ImageIcon(imagenEscalada)
        );

        imagenPlaceholder.setText("");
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

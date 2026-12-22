import java.io.*;
import java.nio.file.*;

public class LoggerApp {

    public static void printHexDump(String path, int maxBytes) {
        try {
            byte[] data = Files.readAllBytes(Paths.get(path));
            int limit = Math.min(data.length, maxBytes);

            System.out.println("\n=== DETAILS BINAIRE (HEX) : " + path + " (" + data.length + " octets) ===");
            if (data.length >= 4) {
                System.out.printf("[INFO] Magic bytes: %02X %02X %02X %02X%n",
                        data[0], data[1], data[2], data[3]);
            }

            for (int i = 0; i < limit; i += 16) {
                System.out.printf("%08X  ", i);
                for (int j = 0; j < 16; j++) {
                    if (i + j < limit) {
                        System.out.printf("%02X ", data[i + j]);
                    } else {
                        System.out.print("   ");
                    }
                }
                System.out.print(" |");
                for (int j = 0; j < 16 && i + j < limit; j++) {
                    int b = data[i + j] & 0xFF;
                    System.out.print((b >= 32 && b <= 126) ? (char) b : '.');
                }
                System.out.println("|");
            }
            System.out.println("===================================================\n");
        } catch (IOException e) {
            System.out.println("[ERREUR] Impossible de lire le binaire: " + e.getMessage());
        }
    }

    public static void main(String[] args) {
        String exePath = null;
        boolean binaryDetail = false;

        for (int i = 0; i < args.length; i++) {
            if ("-exep".equals(args[i]) && i + 1 < args.length) {
                exePath = args[++i];
            } else if ("-bd".equals(args[i])) {
                binaryDetail = true;
            }
        }

        if (exePath == null) {
            System.out.println("Usage: java LoggerApp -exep <chemin> [-bd]");
            return;
        }

        if (binaryDetail) {
            printHexDump(exePath, 256);
        }

        try {
            System.out.println("[LOGGER] Demarrage de : " + exePath);
            ProcessBuilder pb = new ProcessBuilder(exePath);
            pb.redirectErrorStream(true);
            Process proc = pb.start();

            System.out.println("[PROC] Lance avec PID : " + proc.pid());

            try (BufferedReader reader = new BufferedReader(new InputStreamReader(proc.getInputStream()))) {
                String line;
                while ((line = reader.readLine()) != null) {
                    System.out.println("[STDOUT/ERR] " + line);
                }
            }

            int exitCode = proc.waitFor();
            System.out.println("[PROC] Termine avec le code : " + exitCode);

        } catch (Exception e) {
            System.out.println("[ERREUR] Execution impossible : " + e.getMessage());
        }
    }
}

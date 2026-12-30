import java.security.MessageDigest;
import java.sql.*;
import javax.crypto.Cipher;
import javax.servlet.http.*;
import javax.xml.parsers.DocumentBuilderFactory;

public class SafeController {
    public ResultSet getUserSafe(int id, Connection conn) throws Exception {
        PreparedStatement ps = conn.prepareStatement("SELECT id, name FROM users WHERE id = ?");
        ps.setInt(1, id);
        return ps.executeQuery();
    }

    public void parseXmlSafe(java.io.InputStream in) throws Exception {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        dbf.newDocumentBuilder().parse(in);
    }

    public byte[] hashSafe(byte[] data) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        return md.digest(data);
    }

    public Cipher strongCipher() throws Exception {
        return Cipher.getInstance("AES/GCM/NoPadding");
    }
}

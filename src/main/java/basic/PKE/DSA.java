package basic.PKE;
import java.security.KeyFactory;

import java.security.KeyPair;

import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.interfaces.DSAPrivateKey;
import java.security.interfaces.DSAPublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;


/**
 * DSA or ECDSA
 */
public class DSA {
    public static KeyPair initKey() throws Exception{
        KeyPairGenerator  keyPairGenerator = KeyPairGenerator.getInstance("DSA");
        keyPairGenerator.initialize(512); //key长度设置
        KeyPair keyPair = keyPairGenerator.generateKeyPair();
        return keyPair;

    }
    /*
    public static byte[] privateKeySign(byte[] data, DSAPrivateKey dsaPrivateKey) throws Exception{
        PKCS8EncodedKeySpec pkcs8EncodedKeySpec = new PKCS8EncodedKeySpec(dsaPrivateKey.getEncoded());
        KeyFactory keyFactory = KeyFactory.getInstance("DSA");
        PrivateKey privateKey = keyFactory.generatePrivate(pkcs8EncodedKeySpec);
        Signature signature = Signature.getInstance("SHA1withDSA");
        signature.initSign(privateKey);
        signature.update(data);
        byte[] sign = signature.sign();
        return sign;

    }
    */
    public static byte[] privateKeySign(byte[] data, byte[] dsaPrivateKey) throws Exception{
        PKCS8EncodedKeySpec pkcs8EncodedKeySpec = new PKCS8EncodedKeySpec(dsaPrivateKey);
        KeyFactory keyFactory = KeyFactory.getInstance("DSA");
        PrivateKey privateKey = keyFactory.generatePrivate(pkcs8EncodedKeySpec);
        Signature signature = Signature.getInstance("SHA1withDSA");
        signature.initSign(privateKey);
        signature.update(data);
        byte[] sign = signature.sign();
        return sign;

    }
    public static boolean publicKeyVerify(byte[] data,byte[] sign,byte[] dsaPublicKey) throws Exception{
        X509EncodedKeySpec x509EncodedKeySpec = new X509EncodedKeySpec(dsaPublicKey);
        KeyFactory keyFactory = KeyFactory.getInstance("DSA");
        PublicKey publicKey = keyFactory.generatePublic(x509EncodedKeySpec);
        Signature signature = Signature.getInstance("SHA1withDSA");
        signature.initVerify(publicKey);
        signature.update(data);
        boolean result = signature.verify(sign);
        return result;
    }
    public static void main(String[] args){
        try {
            DSA dsa =new DSA();
            KeyPair keyPair = dsa.initKey();
            DSAPrivateKey dsaPrivateKey = (DSAPrivateKey) keyPair.getPrivate();
            DSAPublicKey dsaPublicKey = (DSAPublicKey) keyPair.getPublic();
            String strMsg = "hello";
            byte[]sk = dsaPrivateKey.getEncoded();
            byte[]pk = dsaPublicKey.getEncoded();
            byte[] sign = privateKeySign(strMsg.getBytes(), sk);
            long begin = System.currentTimeMillis();
            boolean result = publicKeyVerify(strMsg.getBytes(),sign, pk);
            long end = System.currentTimeMillis();
            long t1 = end-begin;
            begin = System.currentTimeMillis();
            boolean result1 = publicKeyVerify("hello world".getBytes(),sign, pk);
            end = System.currentTimeMillis();
            long t2 = end-begin;
            System.out.println("JDK DSA verify:"+result);
        }catch (Exception e){
            e.printStackTrace();
        }
    }

}


//public class test {
//
//
//
//    //摘要
//
//    private static final String strMsg = “hold on”;
//
//
//
//    public static void main(String[] args) throws Exception {
//
//        jdkDSA();
//
//    }
//
//
//
//    /
//
//    DSA code的编写与RSA近乎相同
//
//      @throws Exception
//
//     */
//
//    public static void jdkDSA() throws Exception{
//
//        //1.初始化密钥
//
//        KeyPair keyPair = initKey();
//
//
//
//        //2.执行签名（用私钥签名）
//
//        DSAPrivateKey dsaPrivateKey = (DSAPrivateKey) keyPair.getPrivate();
//
//        byte[] sign = privateKeySign(strMsg, dsaPrivateKey);
//
//        String signStr = Base64.encodeBase64String(sign);
//
//        System.out.println(“sign String :”+signStr);//数字签名格式转换，以便报文传输用
//
//
//
//        DSAPublicKey dsaPublicKey = (DSAPublicKey) keyPair.getPublic();
//
//        String publicKeyStr =  Base64.encodeBase64String(dsaPublicKey.getEncoded());
//
//        System.out.println(“publicKeyStr String :”+publicKeyStr);//提供给对端，以便于对端使用公钥验证签名
//
//
//
//
//
//        //3.验证签名（公钥验证签名）
//
//        boolean result = publicKeyVerify(Base64.decodeBase64(signStr), Base64.decodeBase64(publicKeyStr));
//
//        System.out.println(“JDK DSA verify:”+result);
//
//    }
//
//
//
//    /
//
//            1.初始化密钥，采用DSA
//
//    @return
//
//            @throws Exception
//
//     /
//
//    public static KeyPair initKey() throws Exception{
//
//        KeyPairGenerator  keyPairGenerator = KeyPairGenerator.getInstance(“DSA”);
//
//        keyPairGenerator.initialize(512); //key长度设置
//
//        KeyPair keyPair = keyPairGenerator.generateKeyPair();
//
//
//
//        return keyPair;
//
//    }
//
//
//
//
//
//    /
//
//            2.执行签名（用私钥签名）
//
//            @return
//
//            @throws Exception
//
//     /
//
//    public static byte[] privateKeySign(String data,DSAPrivateKey dsaPrivateKey) throws Exception{
//
//        PKCS8EncodedKeySpec pkcs8EncodedKeySpec = new PKCS8EncodedKeySpec(dsaPrivateKey.getEncoded());
//
//        KeyFactory keyFactory = KeyFactory.getInstance(“DSA”);
//
//        PrivateKey privateKey = keyFactory.generatePrivate(pkcs8EncodedKeySpec);
//
//        Signature signature = Signature.getInstance(“SHA1withDSA”);
//
//        signature.initSign(privateKey);
//
//        signature.update(strMsg.getBytes());
//
//        byte[] sign = signature.sign();
//
//
//
//        return sign;
//
//    }
//
//
//
//    /
//
//            3.公钥验证签名（摘要+签名串+公钥）
//
//            @throws Exception
//
//     */
//
//    public static boolean publicKeyVerify(byte[] sign,byte[] dsaPublicKey) throws Exception{
//
//        X509EncodedKeySpec x509EncodedKeySpec = new X509EncodedKeySpec(dsaPublicKey);
//
//        KeyFactory keyFactory = KeyFactory.getInstance(“DSA”);
//
//        PublicKey publicKey = keyFactory.generatePublic(x509EncodedKeySpec);
//
//        Signature signature = Signature.getInstance(“SHA1withDSA”);
//
//        signature.initVerify(publicKey);
//
//        signature.update(strMsg.getBytes());
//
//        boolean result = signature.verify(sign);
//
//
//
//        return result;
//
//    }
//


//}
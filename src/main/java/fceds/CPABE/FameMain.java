package fceds.CPABE;

import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Field;
import it.unisa.dia.gas.jpbc.Pairing;
import it.unisa.dia.gas.plaf.jpbc.pairing.PairingFactory;

import java.util.ArrayList;

public class FameMain {

    // Attribute:
    static String [] attrs = {"PID:0000000001", "MCC-MNC:525-05", "TS:1577867245","email:123456@qq.com"};
    // Message:
    static String message = "SUCI:00000000000000000000000000000000";

    public static void main(String[] args) throws Exception {

        /*
        FAME cpabe = new FAME();

        // Initialisation:
        Instant start_init = Instant.now();
        FAMEMasterKey msk = cpabe.setup();
        Instant end_init = Instant.now();
        System.out.println("~~~~ Setup Complete ~~~~");
        System.out.println("elapsed time:" + Duration.between(start_init, end_init) + "\n");
        String [] attrs1 = {"PID:0000000001", "MCC-MNC:525-05"};
        // Private Key Extraction / Generation:
        Instant start_keygen = Instant.now();
        FAMESecretKey skey = cpabe.keygen(msk, attrs);
        Instant end_keygen = Instant.now();
        System.out.println("~~~~ Keygen Complete ~~~~");
        System.out.println("elapsed time: " + Duration.between(start_keygen, end_keygen) + "\n");

        // Encryption:
        Instant start_enc = Instant.now();

        FAMECipherText cpt = cpabe.encrypt(String.join(" and ", attrs1), message.getBytes());
        Instant end_enc = Instant.now();
        System.out.println("~~~~ Encryption Complete ~~~~");
        System.out.println("elapsed time: " + Duration.between(start_enc, end_enc) + "\n");

        // Decryption:
        Instant start_dec = Instant.now();
        byte[] decrypted = cpabe.decrypt(skey, cpt);
        Instant end_dec = Instant.now();
        System.out.println("~~~~ Decryption Complete ~~~~");
        System.out.println("elapsed time: " + Duration.between(start_dec, end_dec) + "\n");

        // Verification of decryption:
        String dec_message = new String(decrypted);
        if (dec_message.equals(message)) {
            System.out.println("~~~ Verification of Decryption Success ~~~ ");
        } else {
            System.err.println("=== Error: Decrypted text is not the same! ===");
            System.err.println("Original:"+message);
            System.err.println("Decrypted:"+dec_message);
        }
         */

        int DLIN = 2;
        Pairing curveParams = PairingFactory.getPairing("params/a.properties");
        Field G1 = curveParams.getG1();//群G
        Field G2 = curveParams.getG2();
        Field GT = curveParams.getGT();//群GT
        Field Zr = curveParams.getZr();//选随机数
        FAME cpabe = new FAME(curveParams,G1,G2,GT,Zr);
        ArrayList<Element> A = new ArrayList<>();
        ArrayList<Element> B = new ArrayList<>();
        for (int i=0; i<DLIN; i++) {
            A.add(Zr.newRandomElement().getImmutable());//a1 a2
            B.add(Zr.newRandomElement().getImmutable());//b1 b2
        }
        ArrayList<Element> k = new ArrayList<>();
        for (int i=0; i<DLIN+1; i++) {
            k.add(Zr.newRandomElement().getImmutable());       // d1, d2, d3
        }

        Element g = G1.newRandomElement().getImmutable();
        Element h = G2.newRandomElement().getImmutable();
        Element e_gh = curveParams.pairing(g, h).getImmutable();

        ArrayList<Element> h_A = new ArrayList<>();
        for (int i=0; i<DLIN; i++) {
            h_A.add( h.powZn(A.get(i)).getImmutable() );
        }
        h_A.add(h);       // chriz: should be useless

        ArrayList<Element> g_k = new ArrayList<>();
        for (int i=0; i<DLIN+1; i++) {
            g_k.add( g.powZn(k.get(i)).getImmutable() );
        }

        ArrayList<Element> e_gh_kA = new ArrayList<>();//T1,T2
        for (int i=0; i<DLIN; i++) {
            Element kAk = k.get(i).mul(A.get(i)).add(k.get(DLIN)).getImmutable();  // k[i] * A[i] + k[2]
            Element e_gh_kAk = e_gh.powZn(kAk).getImmutable();                     // e_gh ^ (k[i] * A[i] + k[2])
            e_gh_kA.add(e_gh_kAk);
        }
        FAMEMasterKey msk = cpabe.setup(A,B,k,g_k,h_A,e_gh_kA,g,h);
        long begin = System.currentTimeMillis();
        FAMESecretKey skey = cpabe.keygen(curveParams,msk,attrs);
        long end = System.currentTimeMillis();
        System.out.println("keyGen time: " + String.valueOf(end - begin) + "ms");
        String [] attrs1 = {"PID:0000000001", "MCC-MNC:525-05","email:123456@qq.com"};
        begin = System.currentTimeMillis();
        FAMECipherText cpt = cpabe.encrypt(curveParams,String.join(" and ", attrs1), message.getBytes());
        end = System.currentTimeMillis();
        System.out.println("encrypt time: " + String.valueOf(end - begin) + "ms");
        begin = System.currentTimeMillis();
        byte[] decrypted = cpabe.decrypt(curveParams,skey, cpt);
        end = System.currentTimeMillis();
        System.out.println("decrypt time: " + String.valueOf(end - begin) + "ms");

    }
}

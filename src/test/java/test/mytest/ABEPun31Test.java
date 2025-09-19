package test.mytest;

import basic.PairingUtils;
import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Pairing;
import it.unisa.dia.gas.plaf.jpbc.pairing.PairingFactory;
import junit.framework.TestCase;
import mytest.pun31.ABEPun31;
import mytest.pun31.Pun31CipherText;
import mytest.pun31.Pun31MasterPublicKey;
import mytest.pun31.Pun31UserPrivateKey;

import java.io.FileOutputStream;
import java.io.OutputStream;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.util.ArrayList;
import java.util.List;

public class ABEPun31Test extends TestCase {
    private static final String default_path = "benchmarks/mytest/ABEPun31/";
    String CHARSET_NAME = "UTF-8";
    Integer SIZE = 30;
    long[] encryptTime = new long[SIZE];
    long[] decryptTime = new long[SIZE];
    long[] keyGenTime = new long[SIZE];
    long[] keySize = new long[SIZE];
    long[] cipherSize = new long[SIZE];

    long[] punTime = new long[SIZE];
    List<String[]> attrs = new ArrayList<>();
    List<String> policys = new ArrayList<>();

    /**
     * the number of attr change
     */
    public void testAttrChange() {
        Integer maxAttrNum = 21;
        getAttrs(maxAttrNum);
        Integer roundNum = 5;
        for (int i = 0; i < attrs.size(); i++) {
            one_type_attr(i, roundNum, attrs.get(i), policys.get(i));
        }
        try {
            PrintWriter out;
            OutputStream os = new FileOutputStream(default_path + "ABEPun31_attr.txt");
            OutputStreamWriter osw = new OutputStreamWriter(os, CHARSET_NAME);
            out = new PrintWriter(osw, true);
            out.print("keyGen : ");
            for (int i = 0; i < maxAttrNum - 3; i++) {
                out = new PrintWriter(osw, true);
                out.print("\t" + keyGenTime[i] / roundNum);
            }
            out.println();
            out.print("encrypt : ");
            for (int i = 0; i < maxAttrNum - 3; i++) {
                out = new PrintWriter(osw, true);
                out.print("\t" + encryptTime[i] / roundNum);
            }
            out.println();
            out.print("decrypt : ");
            for (int i = 0; i < maxAttrNum - 3; i++) {
                out = new PrintWriter(osw, true);
                out.print("\t" + decryptTime[i] / roundNum);
            }
            out.println();
            out.print("keySize : ");
            for (int i = 0; i < maxAttrNum - 3; i++) {
                out = new PrintWriter(osw, true);
                out.print("\t" + keySize[i] / roundNum);
            }
            out.println();
            out.print("cipherSize : ");
            for (int i = 0; i < maxAttrNum - 3; i++) {
                out = new PrintWriter(osw, true);
                out.print("\t" + cipherSize[i] / roundNum);
            }
            out.println();
        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    public void test1000Attr() {
        String policy = "";
        String[] attr = new String[1024];
        for (int j = 0; j < 1023; j++) {
            attr[j] = String.valueOf(j);
            policy += attr[j] + " and ";
        }
        attr[1023] = String.valueOf(1023);
        policy += attr[1023];
        Integer roundNum = 5;

        one_type_attr(0, roundNum, attr, policy);
        try {
            PrintWriter out;
            OutputStream os = new FileOutputStream(default_path + "ABEPun31_1000_attr.txt");
            OutputStreamWriter osw = new OutputStreamWriter(os, CHARSET_NAME);
            out = new PrintWriter(osw, true);
            out.print("keyGen : ");
            for (int i = 0; i < 1; i++) {
                out = new PrintWriter(osw, true);
                out.print("\t" + keyGenTime[i] / roundNum);
            }
            out.println();
            out.print("encrypt : ");
            for (int i = 0; i < 1; i++) {
                out = new PrintWriter(osw, true);
                out.print("\t" + encryptTime[i] / roundNum);
            }
            out.println();
            out.print("decrypt : ");
            for (int i = 0; i < 1; i++) {
                out = new PrintWriter(osw, true);
                out.print("\t" + decryptTime[i] / roundNum);
            }
            out.println();
            out.print("keySize : ");
            for (int i = 0; i < 1; i++) {
                out = new PrintWriter(osw, true);
                out.print("\t" + keySize[i] / roundNum);
            }
            out.println();
            out.print("cipherSize : ");
            for (int i = 0; i < 1; i++) {
                out = new PrintWriter(osw, true);
                out.print("\t" + cipherSize[i] / roundNum);
            }
            out.println();
        } catch (Exception e) {
            e.printStackTrace();
        }

    }

    /**
     * ֻ������Կ����ʱ�������Ա仯
     */
    public void testKeyGen() {
        Integer maxAttrNum = 12;
        getAttrs(maxAttrNum);
        Integer roundNum = 5;
        for (int i = 0; i < attrs.size(); i++) {
            one_type_attr_kenGen(i, roundNum, attrs.get(i), policys.get(i));
        }
        try {
            PrintWriter out;
            OutputStream os = new FileOutputStream(default_path + "ABEPun31_keyGen.txt");
            OutputStreamWriter osw = new OutputStreamWriter(os, CHARSET_NAME);
            out = new PrintWriter(osw, true);
            out.print("keyGen : ");
            for (int i = 0; i < maxAttrNum - 3; i++) {
                out = new PrintWriter(osw, true);
                out.print("\t" + keyGenTime[i] / roundNum);
            }
            out.println();
        } catch (Exception e) {
            e.printStackTrace();
        }
    }
    /**
     * the number of puncture change
     */
    public void testPunChange() {
        getAttrs(21);
        Integer roundNum = 5;
        Integer punNum = 20;
        for (int i = 0; i <roundNum; i++) {
            one_round_pun(punNum,attrs.get(17),policys.get(17));//������������Ϊ20
        }
        try {
            PrintWriter out;
            OutputStream os = new FileOutputStream(default_path + "ABEPun31_pun.txt");
            OutputStreamWriter osw = new OutputStreamWriter(os, CHARSET_NAME);
            out = new PrintWriter(osw, true);
            out.print("punTime : ");
            for (int i = 0; i < punNum + 1; i++) {
                out = new PrintWriter(osw, true);
                out.print("\t" + punTime[i] / roundNum);
            }
            out.println();
            out.print("decrypt : ");
            for (int i = 0; i < punNum + 1; i++) {
                out = new PrintWriter(osw, true);
                out.print("\t" + decryptTime[i] / roundNum);
            }
            out.println();
            out.print("keySize : ");
            for (int i = 0; i < punNum + 1; i++) {
                out = new PrintWriter(osw, true);
                out.print("\t" + keySize[i] / roundNum);
            }
            out.println();
        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    public void one_round_pun(int punNum,String[] attr,String policy) {
        String pairingParameterPath = "params/a_160_512.properties";
        Pairing pairing = PairingFactory.getPairing(pairingParameterPath);
        ABEPun31 abePun31 = new ABEPun31();
        Pun31MasterPublicKey mpk = abePun31.setup(pairing, attr.length);//ϵͳ��ʼ��
        List<Element> msk = abePun31.getMsk();
        Pun31UserPrivateKey sk = abePun31.keyGen(pairing, mpk, msk,attr);//��Կ����
        try {
            Element message = pairing.getGT().newRandomElement().getImmutable();
            Pun31CipherText cipherText = abePun31.encrypt(pairing, mpk, policy, message);//����
            long begin = System.currentTimeMillis();
            Element remessage = abePun31.decrypt(pairing, mpk, sk, cipherText, message);//����
            long end = System.currentTimeMillis();
            decryptTime[0] += (end - begin);
            keySize[0] += sk.getBytesLen();
            punTime[0] += 0;
            System.out.println("test decrypt ___________");
            for (int i = 0; i < attr.length; i++) {
                Element messageTemp = pairing.getGT().newRandomElement().getImmutable();
                Pun31CipherText cipherTemp = abePun31.encrypt(pairing, mpk, policy, messageTemp);//����
                begin = System.currentTimeMillis();
                Pun31UserPrivateKey punKey = abePun31.puncture(pairing, mpk, sk, cipherTemp);//��������
                end = System.currentTimeMillis();
                keySize[i + 1] += punKey.getBytesLen();
                punTime[i + 1] += (end - begin);
                begin = System.currentTimeMillis();
                Element remessageTemp = abePun31.decrypt(pairing, mpk, punKey, cipherText, message);
                end = System.currentTimeMillis();
                decryptTime[i + 1] += (end - begin);
            }
        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    public void getAttrs(Integer num) {
        for (int i = 3; i < num; i++) {
            String policy = "";
            String[] tmp = new String[i];
            for (int j = 0; j < i - 1; j++) {
                tmp[j] = String.valueOf(j);
                policy += tmp[j] + " and ";
            }
            tmp[i - 1] = String.valueOf(i - 1);
            policy += tmp[i - 1];
            attrs.add(tmp);
            policys.add(policy);
        }
    }

    public void one_type_attr(int index, int roundNum, String[] attr, String policy) {
        String pairingParameterPath = "params/a_160_512.properties";
        Pairing pairing = PairingFactory.getPairing(pairingParameterPath);
        ABEPun31 abePun31 = new ABEPun31();
        Pun31MasterPublicKey mpk = abePun31.setup(pairing, attr.length);//ϵͳ��ʼ��
        List<Element> msk = abePun31.getMsk();
        for (int i = 0; i < roundNum; i++) {
            try {
                long begin = System.currentTimeMillis();
                Pun31UserPrivateKey sk = abePun31.keyGen(pairing, mpk, msk, attr);//��Կ����
                long end = System.currentTimeMillis();
                keyGenTime[index] += (end - begin);
                keySize[index] += sk.getBytesLen();
                begin = System.currentTimeMillis();
                Element message = pairing.getGT().newRandomElement().getImmutable();
                Pun31CipherText cipherText = abePun31.encrypt(pairing, mpk, policy, message);//����
                end = System.currentTimeMillis();
                encryptTime[index] += (end - begin);
                cipherSize[index] = cipherText.getBytesLen();
                begin = System.currentTimeMillis();
                Element remessage = abePun31.decrypt(pairing, mpk, sk, cipherText, message);//����
                end = System.currentTimeMillis();
                decryptTime[index] += (end - begin);

            } catch (Exception e) {
                e.printStackTrace();
            }
        }
    }

    public void one_type_attr_kenGen(int index, int roundNum, String[] attr, String policy) {
        String pairingParameterPath = "params/a_160_512.properties";
        Pairing pairing = PairingFactory.getPairing(pairingParameterPath);
        ABEPun31 abePun31 = new ABEPun31();
        Pun31MasterPublicKey mpk = abePun31.setup(pairing, attr.length);//ϵͳ��ʼ��
        List<Element> msk = abePun31.getMsk();
        for (int i = 0; i < roundNum; i++) {
            try {
                long begin = System.currentTimeMillis();
                Pun31UserPrivateKey sk = abePun31.keyGen(pairing, mpk, msk, attr);//��Կ����
                long end = System.currentTimeMillis();
                keyGenTime[index] += (end - begin);
            } catch (Exception e) {
                e.printStackTrace();
            }
        }
    }

    public void testChange() {
        getAttrs(21);
        String pairingParameterPath = "params/a_160_512.properties";
        Pairing pairing = PairingFactory.getPairing(pairingParameterPath);
        ABEPun31 abePun31 = new ABEPun31();
        String[] attr = attrs.get(17);
        String policy = policys.get(17);
        Pun31MasterPublicKey mpk = abePun31.setup(pairing, attr.length);//ϵͳ��ʼ��
        List<Element> msk = abePun31.getMsk();
        Pun31UserPrivateKey sk = abePun31.keyGen(pairing, mpk, msk,attr);
        int x=sk.getBytesLen();
        try {
            byte[] r1=PairingUtils.SerCipherParameter(sk);
            System.out.println("X = "+x+" r1 = "+r1.length);
            if(r1.length == x){
                System.out.println("yes");
            }else {
                System.out.println("no");
            }
        }catch (Exception e){
            e.printStackTrace();
        }

    }
}

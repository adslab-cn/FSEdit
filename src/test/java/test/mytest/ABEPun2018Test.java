package test.mytest;

import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Pairing;
import it.unisa.dia.gas.plaf.jpbc.pairing.PairingFactory;
import junit.framework.TestCase;
import mytest.pun2018.*;

import java.io.FileOutputStream;
import java.io.OutputStream;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

public class ABEPun2018Test extends TestCase {
    private static final String default_path = "benchmarks/mytest/ABEPun2018/";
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
     * ���Լӽ��������Ա仯��ʱ��
     */
    public void testAttrChange() {
        String pairingParameterPath = "params/a_160_512.properties";
        Pairing pairing = PairingFactory.getPairing(pairingParameterPath);
        Integer maxAttrNum = 21;
        getAttrs(maxAttrNum);
        Integer roundNum = 5;
        for (int i = 0; i < attrs.size(); i++) {
            one_type_attr(i, roundNum, attrs.get(i),policys.get(i));
        }
        try {
            PrintWriter out;
            OutputStream os = new FileOutputStream(default_path + "ABEPun2018_attr.txt");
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

    /**
     * ֻ������Կ���������Ա仯��ʱ��
     */
    public void testKeyGen(){
        String pairingParameterPath = "params/a_160_512.properties";
        Pairing pairing = PairingFactory.getPairing(pairingParameterPath);
        Integer maxAttrNum = 21;
        getAttrs(maxAttrNum);
        Integer roundNum = 5;
        for (int i = 0; i < attrs.size(); i++) {
            one_type_attr_keyGen(i, roundNum, attrs.get(i),policys.get(i));
        }
        try {
            PrintWriter out;
            OutputStream os = new FileOutputStream(default_path + "ABEPun2018_keyGen.txt");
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
     * ���Խ����洩�̱仯��ʱ��
     */
    public void testPunChange() {
        String pairingParameterPath = "params/a_160_512.properties";
        Pairing pairing = PairingFactory.getPairing(pairingParameterPath);
        getAttrs(21);
        Integer punNum =20;//���̴���������������ͬ��Ϊ11
        Integer roundNum = 5;
        for (int i = 0; i < roundNum; i++) {
            one_round_pun(punNum,attrs.get(17),policys.get(17));//������������Ϊ20
        }
        try {
            PrintWriter out;
            OutputStream os = new FileOutputStream(default_path + "ABEPun2018_pun.txt");
            OutputStreamWriter osw = new OutputStreamWriter(os, CHARSET_NAME);
            out = new PrintWriter(osw, true);
            out.print("punTime : ");
            for (int i = 0; i < punNum+1; i++) {
                out = new PrintWriter(osw, true);
                out.print("\t" + punTime[i] / roundNum);
            }
            out.println();
            out.print("decrypt : ");
            for (int i = 0; i < punNum+1; i++) {
                out = new PrintWriter(osw, true);
                out.print("\t" + decryptTime[i] / roundNum);
            }
            out.println();
            out.print("keySize : ");
            for (int i = 0; i <punNum+1; i++) {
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

        Element[] d = new Element[attr.length+1];
        d[attr.length] = pairing.getZr().newElement(attr.length).getImmutable();
        Element[] tags = new Element[attr.length];
        Element[] punTag = new Element[attr.length+1];
        for (int i = 0; i < attr.length; i++) {
            d[i] = pairing.getZr().newElement(i).getImmutable();
            tags[i] = pairing.getZr().newElement(101 + i).getImmutable();
            punTag[i] = pairing.getZr().newElement(201 + i).getImmutable();
        }
        ABEPun2018 abePun = new ABEPun2018();
        Pun2018PublicKey publicKey = abePun.setUp(pairing, attr.length, attr);//��ʼ��0
        Element message = pairing.getGT().newRandomElement().getImmutable();
        try {
            Pun2018CipherText punCipherText = abePun.encrypt(pairing, publicKey, policy, message,tags);//����
            Pun2018UserKey userKey = abePun.keyGen(pairing, publicKey, abePun.getMsk(), attr);//��Կ����
            punTime[0] += 0;
            keySize[0] += userKey.getBytesLen();
            long begin = System.currentTimeMillis();
            Element deMsg = abePun.decrypt(pairing, publicKey, punCipherText, userKey, tags, null, message);//����
            long end = System.currentTimeMillis();
            decryptTime[0] += (end - begin);
            for (int i = 0; i < punNum; i++) {
                begin = System.currentTimeMillis();
                Map<String, Pun2018PunctureKey> punkey = abePun.puncture(pairing, publicKey, userKey.getPunctureKey(), punTag[i]);//������Կ,����tag��Ҫ��d�����
                Pun2018UserKey punUserKey = userKey;
                punUserKey.setPunctureKey(punkey);
                end = System.currentTimeMillis();
                punTime[i+1] += (end - begin);
                keySize[i+1] += punUserKey.getBytesLen();
                begin = System.currentTimeMillis();
                Element deMsg1 = abePun.decrypt(pairing, publicKey, punCipherText, punUserKey, tags, null, message);
                end = System.currentTimeMillis();
                decryptTime[i+1] += (end - begin);
            }
        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    public void one_type_attr(int index, int roundNum,String[] attr,String policy) {
        String pairingParameterPath = "params/a_160_512.properties";
        Pairing pairing = PairingFactory.getPairing(pairingParameterPath);
        Element[] d = new Element[attr.length+1];
        d[attr.length] = pairing.getZr().newElement(attr.length).getImmutable();
        Element[] tags = new Element[attr.length];
        for (int i = 0; i < attr.length; i++) {
            d[i] = pairing.getZr().newElement(i).getImmutable();
            tags[i] = pairing.getZr().newElement(101 + i).getImmutable();
        }
        ABEPun2018 abePun = new ABEPun2018();
        Pun2018PublicKey publicKey = abePun.setUp(pairing, attr.length, attr);//��ʼ��0
        for (int j = 0; j < roundNum; j++) {
            try {
                long begin = System.currentTimeMillis();
                Element message = pairing.getGT().newRandomElement().getImmutable();
                Pun2018CipherText punCipherText = abePun.encrypt(pairing, publicKey, policy, message,tags);//����
                long end = System.currentTimeMillis();
                encryptTime[index] += (end - begin);
                cipherSize[index] += punCipherText.getBytesLen();

                begin = System.currentTimeMillis();
                Pun2018UserKey userKey = abePun.keyGen(pairing, publicKey, abePun.getMsk(), attr);//��Կ����
                end = System.currentTimeMillis();
                keyGenTime[index] += (end - begin);
                keySize[index] += userKey.getBytesLen();

                begin = System.currentTimeMillis();
                Element deMsg = abePun.decrypt(pairing, publicKey, punCipherText, userKey, tags, null, message);//����
                end = System.currentTimeMillis();
//                System.out.println("decrypt time: "+(end-begin));
                decryptTime[index] += (end - begin);
//                System.out.println("attr: "+index);
//                Element tag = pairing.getZr().newElement(101);//����tag��Ҫ��d�����
////                Element deMsg = abePun.decrypt(pairing,publicKey,punCipherText,userKey,d ,tag);//����

//                begin = System.currentTimeMillis();
//                Map<String, Pun2018PunctureKey> punkey = abePun.punture(pairing,publicKey,userKey.getPunctureKey(),tag);//������Կ
//                Pun2018UserKey punKey = userKey;
//                punKey.setPunctureKey(punkey);
//                Element deMsg1 = abePun.decrypt(pairing,publicKey,punCipherText,punKey,d ,tag);
//                end = System.currentTimeMillis();
//                punTime[i]+=(end-begin);
            } catch (Exception e) {
                e.printStackTrace();
            }
        }
    }
    public void one_type_attr_keyGen(int index, int roundNum,String[] attr,String policy) {
        String pairingParameterPath = "params/a_160_512.properties";
        Pairing pairing = PairingFactory.getPairing(pairingParameterPath);
        Element[] d = new Element[attr.length+1];
        d[attr.length] = pairing.getZr().newElement(attr.length).getImmutable();
        Element[] tags = new Element[attr.length];
        for (int i = 0; i < attr.length; i++) {
            d[i] = pairing.getZr().newElement(i).getImmutable();
            tags[i] = pairing.getZr().newElement(101 + i).getImmutable();
        }
        ABEPun2018 abePun = new ABEPun2018();
        Pun2018PublicKey publicKey = abePun.setUp(pairing, attr.length, attr);//��ʼ��0
        for (int j = 0; j < roundNum; j++) {
            try {
                Element message = pairing.getGT().newRandomElement().getImmutable();
                Pun2018CipherText punCipherText = abePun.encrypt(pairing, publicKey, policy, message,tags);//����
                long begin = System.currentTimeMillis();
                Pun2018UserKey userKey = abePun.keyGen(pairing, publicKey, abePun.getMsk(), attr);//��Կ����
                long end = System.currentTimeMillis();
                keyGenTime[index] += (end - begin);
            } catch (Exception e) {
                e.printStackTrace();
            }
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

}

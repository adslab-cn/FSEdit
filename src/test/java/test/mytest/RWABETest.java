package test.mytest;

import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Pairing;
import it.unisa.dia.gas.plaf.jpbc.pairing.PairingFactory;
import junit.framework.TestCase;
import mytest.rwabe.Ciphertext;
import mytest.rwabe.MasterSecretKey;
import mytest.rwabe.RWABEEngine;
import mytest.rwabe.SecretKey;

import java.io.*;

public class RWABETest extends TestCase {
    private static final String default_path = "benchmarks/mytest/ABE/";
    String[] userAttr;
    String policys;
    String CHARSET_NAME = "UTF-8";
    // Message:
    String message = "SUCI:00000000000000000000000000000000";
    String pairingParameterPath = "params/a.properties";
    Integer SIZE = 30;
    long[] keyGenTime = new long[SIZE];
    long[] encryptTime = new long[SIZE];
    long[] decryptTime = new long[SIZE];
    Integer roundNum = 5;
    public void testAttrChange() {
        Integer maxAttrNum = 11;
        for (int i = 4; i < maxAttrNum; i++) {
            one_type_attr(i - 4, i, roundNum);
            System.out.println("=========================  "+i+" ========================");
        }

        String fileName = default_path + "RWABE_attr.txt";
        writeResult(maxAttrNum-4,roundNum,fileName);

    }

    public void one_type_attr(int index, int attrNum, int roundNum) {
        getAttrs(attrNum);
        Pairing pairing = PairingFactory.getPairing(pairingParameterPath);
        RWABEEngine engine = new RWABEEngine();//asymetric
        MasterSecretKey msk = engine.Setup(pairing);
            for (int i = 0; i < roundNum; i++) {
                try {
                    Element message = pairing.getGT().newRandomElement().getImmutable();
                    System.out.println("message:"+message);
                    long begin = System.currentTimeMillis();
                    SecretKey sk = engine.KeyGen(msk,userAttr);
                    long end = System.currentTimeMillis();
                    keyGenTime[index] += end - begin;
                    begin = System.currentTimeMillis();
                    Ciphertext ct = engine.Encrypt(policys,message);
                    end = System.currentTimeMillis();
                    encryptTime[index] += end - begin;
                    begin = System.currentTimeMillis();
                    Element m = engine.Decrypt(sk,ct);
                    end = System.currentTimeMillis();
                    decryptTime[index] += end - begin;
                    System.out.println("DECRYPT m:"+m);


//                    PairingParameters params = new PropertiesParameters().load(new ByteArrayInputStream(a.getBytes()));
//                    Pairing pairing = PairingFactory.getPairing(params);
//                    RWABEEngine engine = new RWABEEngine();//asymetric
//                    MasterSecretKey msk = engine.Setup(pairing);
//                    Element message = pairing.getGT().newRandomElement().getImmutable();
//                    System.out.println("message:"+message);
//                    SecretKey sk = engine.KeyGen(msk,userAttr);
//                    Ciphertext ct = engine.Encrypt(policys,message);
//                    Element m = engine.Decrypt(sk,ct);
//                    System.out.println("m:"+m);
                }catch (Exception e){
                    e.printStackTrace();
                }
            }
    }
    public void writeResult(int num,int roundNum,String fileName){
        try {
            PrintWriter out;
            OutputStream os = new FileOutputStream(fileName);
            OutputStreamWriter osw = new OutputStreamWriter(os, CHARSET_NAME);
            out = new PrintWriter(osw, true);
            out.print("keyGenTime : ");
            for (int i = 0; i < num; i++) {
                out = new PrintWriter(osw, true);
                out.print("\t" + keyGenTime[i] / roundNum);
            }
            out.println();
            out.print("encryptTime : ");
            for (int i = 0; i < num; i++) {
                out = new PrintWriter(osw, true);
                out.print("\t" + encryptTime[i] / roundNum);
            }
            out.println();
            out.print("decryptTime : ");
            for (int i = 0; i < num; i++) {
                out = new PrintWriter(osw, true);
                out.print("\t" + decryptTime[i] / roundNum);
            }
            out.println();
        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    public void getAttrs(Integer num) {
        String[] signAttrTmp = new String[num];
        String[] sanAttrsTmp = new String[num];
        String[] absPolicyTmp = new String[num + 1];
        String policy = "";
        for (int i = 0; i < num-1; i++) {
            sanAttrsTmp[i] = String.valueOf(200 + i);
            signAttrTmp[i] = String.valueOf(200 + i);
            absPolicyTmp[i] = String.valueOf(200 + i);
            policy += sanAttrsTmp[i] + " and ";
        }
        signAttrTmp[num - 1] = String.valueOf(200 + num - 1);
        policy += signAttrTmp[num - 1];
        userAttr = signAttrTmp;
        policys = policy;
    }

}

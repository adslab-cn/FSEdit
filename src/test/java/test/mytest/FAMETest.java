package test.mytest;

import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Field;
import it.unisa.dia.gas.jpbc.Pairing;
import it.unisa.dia.gas.plaf.jpbc.pairing.PairingFactory;
import junit.framework.TestCase;
import fceds.CPABE.*;
import java.io.FileOutputStream;
import java.io.OutputStream;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.util.ArrayList;

public class FAMETest extends TestCase {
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

        String fileName = default_path + "FAME_attr.txt";
        writeResult(maxAttrNum-4,roundNum,fileName);

    }

    public void one_type_attr(int index, int attrNum, int roundNum) {
        Pairing curveParams = PairingFactory.getPairing(pairingParameterPath);
        getAttrs(attrNum);
        int DLIN = 2;
        Field G1 = curveParams.getG1();//群G
        Field G2 = curveParams.getG2();
        Field GT = curveParams.getGT();//群GT
        Field Zr = curveParams.getZr();//选随机数
        FAME1 cpabe = new FAME1(curveParams, G1, G2, GT, Zr);
        ArrayList<Element> A = new ArrayList<>();
        ArrayList<Element> B = new ArrayList<>();
        for (int i = 0; i < DLIN; i++) {
            A.add(Zr.newRandomElement().getImmutable());//a1 a2
            B.add(Zr.newRandomElement().getImmutable());//b1 b2
        }
        ArrayList<Element> k = new ArrayList<>();
        for (int i = 0; i < DLIN + 1; i++) {
            k.add(Zr.newRandomElement().getImmutable());       // d1, d2, d3
        }

        Element g = G1.newRandomElement().getImmutable();
        Element h = G2.newRandomElement().getImmutable();
        Element e_gh = curveParams.pairing(g, h).getImmutable();

        ArrayList<Element> h_A = new ArrayList<>();
        for (int i = 0; i < DLIN; i++) {
            h_A.add(h.powZn(A.get(i)).getImmutable());
        }
        h_A.add(h);       // chriz: should be useless

        ArrayList<Element> g_k = new ArrayList<>();
        for (int i = 0; i < DLIN + 1; i++) {
            g_k.add(g.powZn(k.get(i)).getImmutable());
        }

        ArrayList<Element> e_gh_kA = new ArrayList<>();//T1,T2
        for (int i = 0; i < DLIN; i++) {
            Element kAk = k.get(i).mul(A.get(i)).add(k.get(DLIN)).getImmutable();  // k[i] * A[i] + k[2]
            Element e_gh_kAk = e_gh.powZn(kAk).getImmutable();                     // e_gh ^ (k[i] * A[i] + k[2])
            e_gh_kA.add(e_gh_kAk);
        }
        try {
            for (int i = 0; i < roundNum; i++) {
//                long begin = System.currentTimeMillis();
                FAMEMasterKey msk = cpabe.setup(A, B, k, g_k, h_A, e_gh_kA, g, h);
//                long end = System.currentTimeMillis();
                long begin = System.currentTimeMillis();
                FAMESecretKey skey = cpabe.keygen(curveParams, msk, userAttr);
                long end = System.currentTimeMillis();
                keyGenTime[index] += end - begin;
                begin = System.currentTimeMillis();
                Element msg = curveParams.getGT().newRandomElement().getImmutable();
                System.out.println("message:"+msg);
                FAMECipherText cpt = cpabe.encrypt(curveParams,policys, msg);
                end = System.currentTimeMillis();
                encryptTime[index] += end - begin;
//                System.out.println("encrypt time: " + String.valueOf(end - begin) + "ms");
                begin = System.currentTimeMillis();
                Element decryptMsg = cpabe.decrypt(curveParams, skey, cpt);
                System.out.println("DECRYPT message:"+decryptMsg);
                end = System.currentTimeMillis();
                decryptTime[index] += end - begin;
//                System.out.println("decrypt time: " + String.valueOf(end - begin) + "ms");
            }

        } catch (Exception e) {
            e.printStackTrace();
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

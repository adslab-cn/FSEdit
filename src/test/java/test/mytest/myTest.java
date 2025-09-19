package test.mytest;

import Jama.Matrix;
import basic.PairingUtils;
import basic.access.AccessControlEngine;
import basic.access.AccessControlParameter;
import basic.access.UnsatisfiedAccessControlException;
import basic.access.lsss.LSSSPolicyParameter;
import basic.access.lsss.lw10.LSSSLW10Engine;
import basic.access.parser.ParserUtils;
import basic.access.parser.PolicySyntaxException;
import basic.utils.MSP_ANDOR;
import com.alibaba.fastjson.JSONObject;
import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Pairing;
import it.unisa.dia.gas.plaf.jpbc.pairing.PairingFactory;
import junit.framework.TestCase;
import mytest.pun31.ABEPun31;
import org.junit.Test;
import fceds.CPABE.AESCoder;

import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import java.io.*;
import java.security.SecureRandom;
import java.util.*;

public class myTest extends TestCase {

    @Test
    public void testOne() {
        double pr = 0.001;
        int n = 3;

        double l = -1 * (n * Math.log(pr)) / Math.pow(Math.log(2), 2);
        double k = Math.ceil((l * Math.log(2) / n));
        System.out.println("l: " + l + "k: " + k);

    }

    @Test
    public void testTemp() {
        int[] res = getLK(4);
        System.out.println("l: " + res[0] + " ,k: " + res[1]);

    }

//测试G1\G2的指数，和hash到G1/G2的时间
    public void testG1G2_H1H2(){
        String[] param = new String[]{"MNT159", "MNT224"};
        String default_path = "benchmarks/mytest/";
        Pairing pairing;
        for (int j = 0; j < param.length; j++) {
            pairing = PairingFactory.getPairing("params/" + param[j] + ".properties");
            String fileName = default_path + "H1H2_G1G2_" + param[j] + ".txt";
            try {
                long[] res = new long[4];
                int len =1000;

                Element[] h1 = new Element[len];
                long begin = System.currentTimeMillis();
                for(int i=0;i<len;i++){
                    byte[] bytes = String.valueOf(i).getBytes();
                    h1[i] = basic.utils.PairingUtils.MapByteArrayToGroup(pairing, bytes, basic.utils.PairingUtils.PairingGroupType.G1);
                }
                long end = System.currentTimeMillis();
                res[0] = end-begin;

                Element[] h2 = new Element[len];
                begin = System.currentTimeMillis();
                for(int i=0;i<len;i++){
                    byte[] bytes = String.valueOf(i).getBytes();
                    h2[i]= basic.utils.PairingUtils.MapByteArrayToGroup(pairing, bytes, basic.utils.PairingUtils.PairingGroupType.G2);
                }
                end = System.currentTimeMillis();
                res[1] = end-begin;

                Element r = pairing.getZr().newRandomElement().getImmutable();
                begin = System.currentTimeMillis();
                for (int i=0;i<len;i++){
                    h1[i].powZn(r).getImmutable();
                }
                end = System.currentTimeMillis();
                res[2] = end-begin;

                Element s = pairing.getZr().newRandomElement().getImmutable();
                begin = System.currentTimeMillis();
                for (int i=0;i<len;i++){
                    h2[i].powZn(s).getImmutable();
                }
                end = System.currentTimeMillis();
                res[3] = end-begin;
//                for(int i=0;i<roundNum;i++){
//                    System.out.println("=========================round   " + i + " ========================");

                String out = "";
                String[] gh = new String[]{"H1","H2","G1","G2"};
                for(int i=0;i<res.length;i++){
                        out+=gh[i]+": "+String.valueOf(res[i])+"  ";

                }
                File file = new File(fileName);
                if (!file.exists()) {
                    file.createNewFile();
                }
                FileOutputStream fos1=new FileOutputStream(file);
                OutputStreamWriter dos1=new OutputStreamWriter(fos1);
                dos1.write(out);
                dos1.close();
            }catch (Exception e){
                e.printStackTrace();
            }
        }
    }

    public int[] getLK(int attrNum) {
        double pr = 0.001;
        int n = attrNum;
        double l = -1 * (n * Math.log(pr)) / Math.pow(Math.log(2), 2);
        double k = Math.ceil((l * Math.log(2) / n));
        int[] res = new int[2];
        res[0] = (int) Math.round(l);
        res[1] = (int) k;
        return res;
//        �������룺Math.round()
//        ȡС������������������Math.floor()
//        ȡ�������������С������Math.ceil(
    }

    public class MySample implements Serializable {
        List<Element> Kn2p;

        public MySample(List<Element> Kn2p) {
            this.Kn2p = Kn2p;
        }

        int l = 0;

        public Integer getBytes() {
            int l = 0;
            for (int i = 0; i < Kn2p.size(); i++) {
                if (Kn2p.get(i) != null) {
                    l += Kn2p.get(i).toBytes().length;
                }
            }
            return l;
        }

    }

    public void testSize() {
        String pairingParameterPath = "params/a_160_512.properties";
        Pairing pairing = PairingFactory.getPairing(pairingParameterPath);
        List<Element> Kn2p = new ArrayList<>();
        for (int i = 0; i < 50; i++) {
            Kn2p.add(pairing.getZr().newElement(i).getImmutable());
        }
        MySample tt = new MySample(Kn2p);
        List<Element> Kn2p1 = new ArrayList<>();
        ;
        for (int i = 0; i < 10; i++) {

            Kn2p1.add(pairing.getZr().newElement(i).getImmutable());
//            Kn2p1.set(i,null);
//            Kn2p1.remove(i);
        }
        Kn2p1.set(0, null);
        MySample tt1 = new MySample(Kn2p1);
//        Integer x1 = tt1.toString().getBytes().length;
//        Integer x2 = tt.toString().getBytes().length;
        Integer x1 = tt1.getBytes();
        Integer x2 = tt.getBytes();
        if (x1 == x2) {
            System.out.println("yes: " + x1);
        } else {
            System.out.println("no: " + x1 + "      " + x2);
        }
    }

    public void testTwo() {
        String pairingParameterPath = "params/a_160_512.properties";
        Pairing pairing = PairingFactory.getPairing(pairingParameterPath);
        ABEPun31 abePun31 = new ABEPun31();
        int[] tt = abePun31.getLK(8);
        System.out.println(tt[0] + "   " + tt[1]);
    }

    public void testStringMap() {
        Map<String, Integer> hij = new HashMap<>();
        int x = 12;
        int num = 0;
        int[][] s = new int[x][];
        for (int i = 0; i < x; i++) {
            String c = String.valueOf(i);
            int[] tt = new int[x];
            for (int j = 0; j < x; j++) {
                String c1 = c + "-" + String.valueOf(j);
                hij.put(c1, i + j);
                tt[j] = i + j;
                num++;
                System.out.println(c1);
            }
            s[i] = tt;
        }
        System.out.println(num);
    }

    public void testSet() {
//        Set<String> result = new HashSet<>();
//        Set<String> A = new HashSet<>();
//        A.add("1");
//        A.add("2");
//        A.add("3");
//        A.add("4");
//        Set<String> B = new HashSet<>();
//        B.add("3");
//        B.add("4");
//        B.add("5");
//        result.addAll(A);
//        result.retainAll(B);
//        System.out.println("���� = " + result);
//        result.addAll(A);
//        result.removeAll(B);
//        System.out.println("� = "+result);
//        result.addAll(A);
//        result.addAll(B);
//        System.out.println("���� = "+result);
//
        Set<Integer> result1 = new HashSet<>();
        Set<Integer> A = new HashSet<>();
        A.add(1);
        A.add(2);
        A.add(3);
        A.add(4);
        Set<Integer> B = new HashSet<>();
        B.add(3);
        B.add(4);
        B.add(5);
        result1.addAll(A);
        result1.retainAll(B);
        System.out.println("交集 = " + result1);
        result1.addAll(A);
        result1.removeAll(B);
        System.out.println("差集 = " + result1);
        result1.addAll(A);
        result1.addAll(B);
        System.out.println("并集= " + result1);


        String pairingParameterPath = "params/a_160_512.properties";
        Pairing pairing = PairingFactory.getPairing(pairingParameterPath);
        Set<Element> result = new HashSet<>();
        Set<Element> A1 = new HashSet<>();
        A1.add(pairing.getZr().newElement(1).getImmutable());
        A1.add(pairing.getZr().newElement(2).getImmutable());
        A1.add(pairing.getZr().newElement(3).getImmutable());
        A1.add(pairing.getZr().newElement(4).getImmutable());
        Set<Element> B1 = new HashSet<>();
        B1.add(pairing.getZr().newElement(3).getImmutable());
        B1.add(pairing.getZr().newElement(4).getImmutable());
        B1.add(pairing.getZr().newElement(5).getImmutable());
        result.addAll(A1);
        result.retainAll(B1);
        System.out.println("���� = " + result);
        result.addAll(A1);
        result.removeAll(B1);
        System.out.println("� = " + result);
        result.addAll(A1);
        result.addAll(B1);
        System.out.println("���� = " + result);
//        Element t1= pairing.getZr().newElement(1).getImmutable();
//        Element t2= pairing.getZr().newElement(1).getImmutable();
//        Element t1= pairing.getZr().newElementFromBytes(new String("1").getBytes()).getImmutable();
//        Element t2= pairing.getZr().newElementFromBytes(new String("1").getBytes()).getImmutable();
        Element t1 = pairing.getZr().newRandomElement().getImmutable();
        Element t2 = pairing.getZr().newElementFromBytes(t1.toBytes()).getImmutable();
        if (t1.isEqual(t2)) {
            System.out.println("yes");
        } else {
            System.out.println("no");
        }
    }

    public void testByte() {
        String pairingParameterPath = "params/a_160_512.properties";
        Pairing pairing = PairingFactory.getPairing(pairingParameterPath);
        Element T = pairing.getZr().newRandomElement().getImmutable();
        List<byte[]> res = new ArrayList<>();
        List<Element> e = new ArrayList<>();
        for (int i = 0; i < 5; i++) {
            Element TT = pairing.getZr().newRandomElement().getImmutable();
            e.add(TT);
            byte[] temp = TT.toBytes();
            res.add(temp);
        }
        JSONObject obj = new JSONObject();
        obj.put("1", res);
        String t = obj.toString();
        JSONObject RR = JSONObject.parseObject(t);
        List<byte[]> cc = (List<byte[]>) RR.get("1");
        Element tt = pairing.getZr().newElementFromBytes(cc.get(0));
        if (tt.isEqual(e.get(0))) {
            System.out.println("yes");
        } else {
            System.out.println("no");
        }

        System.out.println(t);
    }

    public void testNk() {
        PASSTest tt = new PASSTest();
        for (int i = 5; i < 51; i++) {
            int[] re = tt.getNK(i);
            System.out.println("attr= " + i + ",  n= " + re[0] + ",  k= " + re[1]);
        }
    }

    public void testKey() {
        String pairingParameterPath = "params/a_160_512.properties";
        Pairing pairing = PairingFactory.getPairing(pairingParameterPath);
        String policy = "200 and 201 and 202";
        List<Integer> am = new ArrayList<>(Arrays.asList(0, 1, 2));
        List<byte[]> zeTa_i = new ArrayList<>();
        for (int i = 0; i < 200; i++) {
            zeTa_i.add(pairing.getG1().newRandomElement().getImmutable().toBytes());
        }
        JSONObject abeMsg = new JSONObject();
        abeMsg.put("adm", am);
        abeMsg.put("zeTa_i", zeTa_i);
        abeMsg.put("policy", policy);
        String abeMsg1 = abeMsg.toString();
        Element t = pairing.getG1().newRandomElement();
        AESCoder T = new AESCoder();
        try {
            System.out.println();
//            long t1 = System.currentTimeMillis();
            byte[] res = AESCoder.encrypt(t.toBytes(), abeMsg.toString().getBytes());
//            long t2 = System.currentTimeMillis();
//            long time1 =t2-t1;
            long t3 = System.currentTimeMillis();
            AESCoder.decrypt(t.toBytes(), res);
            long t4 = System.currentTimeMillis();
            long time2 = t4 - t3;
            byte[] d1 = getRawKey(t.toBytes());
            byte[] d2 = getRawKey(t.toBytes());
//            Element t1 = pairing.getG1().newRandomElement();
        } catch (Exception e) {
            e.printStackTrace();
        }

    }

    private static byte[] getRawKey(byte[] seed) throws Exception {
        KeyGenerator kgen = KeyGenerator.getInstance("AES");
        SecureRandom sr = SecureRandom.getInstance("SHA1PRNG");
        sr.setSeed(seed);
        kgen.init(128, sr); // 192 and 256 bits may not be available
        SecretKey skey = kgen.generateKey();
        byte[] raw = skey.getEncoded();
        return raw;
    }

    public void testA() {
        String pairingParameterPath = "params/f_160.properties";
        Pairing pairing = PairingFactory.getPairing(pairingParameterPath);


        Element zr = pairing.getZr().newZeroElement().getImmutable();
        Element zr1 = pairing.getZr().newOneElement().getImmutable();
        Element g = pairing.getG1().newRandomElement().getImmutable();
        Element h = pairing.getG2().newRandomElement().getImmutable();
        Element zr2 = pairing.getZr().newRandomElement().getImmutable();
        Element zr3 = pairing.getZr().newRandomElement().getImmutable();
        Element res1 = pairing.pairing(g.powZn(zr2), h).getImmutable();
        Element res2 = pairing.pairing(g, h.powZn(zr2)).getImmutable();
        if (res1.isEqual(res2)) {
            System.out.println("ok1");
        } else {
            System.out.println("no1");
        }

        Element tem = g.powZn(zr).getImmutable();
        if (g.isEqual(tem)) {
            System.out.println("ok");
        } else {
            System.out.println("no");
        }
        Element tem1 = g.powZn(zr1).getImmutable();
        Element tem2 = g.powZn(zr).getImmutable();
//        Boolean r=pairing.isSymmetric();//对称
//        String pairingParameterPath1 = "a.properties"; //运行出错
//        Pairing pairing1 = PairingFactory.getPairing(pairingParameterPath1);
//        Boolean r1=pairing1.isSymmetric();//非对称
//        int x=9;
//        Element T = pairing.getG1().newRandomElement().getImmutable();
//
//        Benchmark be = new  Benchmark();
//        be.test();
    }

    public void testByteToBit() {
        String pairingParameterPath = "params/a_160_512.properties";
        Pairing pairing = PairingFactory.getPairing(pairingParameterPath);
        Element g1 = pairing.getG1().newRandomElement().getImmutable();
        byte[] g1Byte = g1.toBytes();
        byte[] r = PairingUtils.hash(g1Byte);
        int[] res = byteToBit(r);
        System.out.println(res);
    }

    public int[] byteToBit(byte[] byteMsg) {
        int[] re = new int[byteMsg.length * 8];
        int num = 0;
        for (int i = 0; i < byteMsg.length; i++) {
            for (int j = 7; j >= 0; j--) {
                re[num++] = ((byteMsg[i] >> j) & 0x1);

            }

        }
        return re;
    }


    public void testTime() {
//        String pairingParameterPath = "params/a_160_512.properties";
        String pairingParameterPath = "params/a.properties";
//        String pairingParameterPath = "params/f_160.properties";
        Pairing pairing = PairingFactory.getPairing(pairingParameterPath);
        Element g1 = pairing.getG1().newRandomElement().getImmutable();
        Element g2 = pairing.getG1().newRandomElement().getImmutable();
        Element zr = pairing.getZr().newRandomElement().getImmutable();
        Element h1 = pairing.getG2().newRandomElement().getImmutable();
        Element h2 = pairing.getG2().newRandomElement().getImmutable();
        Element e1 = pairing.pairing(g1, h1).getImmutable();
        Element e2 = pairing.pairing(g2, h2).getImmutable();
        int num = 500;
        long begin = System.currentTimeMillis();
        for (int i = 0; i < num; i++) {
            g1.powZn(zr);
        }
        long end = System.currentTimeMillis();
        System.out.println("G1 powZn Time: " + (end - begin) / num);
        begin = System.currentTimeMillis();
        for (int i = 0; i < num; i++) {
            h1.powZn(zr);
        }
        end = System.currentTimeMillis();
        System.out.println("G2 powZn Time: " + (end - begin) / num);
        begin = System.currentTimeMillis();
        for (int i = 0; i < num; i++) {
            e1.powZn(zr);
        }
        end = System.currentTimeMillis();
        System.out.println("GT powZn Time: " + (end - begin) / num);
        begin = System.currentTimeMillis();
        for (int i = 0; i < num; i++) {
            g1.mul(g2);
        }
        end = System.currentTimeMillis();
        System.out.println("G1 mul Time: " + (end - begin) / num);
        begin = System.currentTimeMillis();
        for (int i = 0; i < num; i++) {
            h1.mul(h2);
        }
        end = System.currentTimeMillis();
        System.out.println("G2 mul Time: " + (end - begin) / num);
        begin = System.currentTimeMillis();
        for (int i = 0; i < num; i++) {
            e1.mul(e2);
        }
        end = System.currentTimeMillis();
        System.out.println("GT mul Time: " + (end - begin) / num);
        begin = System.currentTimeMillis();
        for (int i = 0; i < num; i++) {
            pairing.pairing(g1, h1);
        }
        end = System.currentTimeMillis();
        System.out.println("pairing Time: " + (end - begin) / num);
    }

    public void testFeiDuicheng() {
        String pairingParameterPath1 = "a.properties"; //运行出错
        Pairing pairing1 = PairingFactory.getPairing(pairingParameterPath1);
        Element g1 = pairing1.getG1().newRandomElement().getImmutable();
        Element g2 = pairing1.getG2().newRandomElement().getImmutable();
//        Element g3 = g1.mul(g2).getImmutable();
        if (pairing1.pairing(g1, g2).isEqual(pairing1.pairing(pairing1.getG1().newElementFromBytes(g2.toBytes()), pairing1.getG2().newElementFromBytes(g1.toBytes())))) {
            System.out.println("ok");
        } else {
            System.out.println("no");
        }
        Boolean r1 = pairing1.isSymmetric();//非对称
        int x = 9;
    }

    public void testPolicy() {
        String pairingParameterPath = "params/a_160_512.properties";
        Pairing pairing = PairingFactory.getPairing(pairingParameterPath);
        AccessControlEngine accessControlEngine = LSSSLW10Engine.getInstance();
        AccessControlParameter accessControlParameter;
        try {
//            String accessPolicy = "((ONE and THREE) and (TWO OR FOUR))";
//            String accessPolicy = "((1 and 2 and 3) or (4 and 5))";
//            String accessPolicy = "((1 and 2 and 3) or (4))";
            String accessPolicy = "1 and 2 and 3 and 4";
            int[][] accessPolicyIntArrays = ParserUtils.GenerateAccessPolicy(accessPolicy);
            String[] attrs = ParserUtils.GenerateRhos(accessPolicy);
            accessControlParameter = accessControlEngine.generateAccessControl(accessPolicyIntArrays, attrs);
            LSSSPolicyParameter lsssPolicyParameter = (LSSSPolicyParameter) accessControlParameter;
            String[] aes = lsssPolicyParameter.getRhos();
            int[][] lsssMatrix = lsssPolicyParameter.getLSSSMatrix();

            MSP_ANDOR msp = new MSP_ANDOR();
            Map<String, Element[]> mspMatrix = msp.convert_policy_to_msp(pairing, accessPolicy);
            double[][] lsssMatrix_1 = new double[lsssMatrix.length][lsssMatrix[0].length];
            for (int i = 0; i < lsssMatrix_1.length; i++) {
                for (int j = 0; j < lsssMatrix[0].length; j++) {
                    lsssMatrix_1[i][j] = (double) lsssMatrix[i][j];
                }
            }
            Matrix msx = new Matrix(lsssMatrix_1);
            int msx_r = msx.rank();
            int row = lsssPolicyParameter.getRow();
            int column = lsssPolicyParameter.getColumn();
        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    public void test_g_pown() {
        String pairingParameterPath = "params/MNT159.properties";
        Pairing pairing = PairingFactory.getPairing(pairingParameterPath);
        Element g = pairing.getG1().newRandomElement().getImmutable();
        Element one = pairing.getZr().newOneElement().getImmutable();
        Element temp = g.powZn(one.negate());
        Element h = pairing.getG2().newRandomElement().getImmutable();

        Element t = pairing.getGT().newRandomElement().getImmutable();
        Element r = pairing.getZr().newRandomElement().getImmutable();
        long begin = System.currentTimeMillis();
        for (int i = 0; i < 1000; i++) {
            g.powZn(r);
        }
        long end = System.currentTimeMillis();
        System.out.println("g pown:  " + (end - begin));

        begin = System.currentTimeMillis();
        for (int i = 0; i < 1000; i++) {
            g.invert();
        }
        end = System.currentTimeMillis();
        System.out.println("g invert:  " + (end - begin));

        begin = System.currentTimeMillis();
        for (int i = 0; i < 1000; i++) {
            g.powZn(one.negate());
        }
        end = System.currentTimeMillis();
        System.out.println("g pown negate:  " + (end - begin));

        begin = System.currentTimeMillis();
        for (int i = 0; i < 1000; i++) {
            h.powZn(r);
        }
        end = System.currentTimeMillis();
        System.out.println("h pown:  " + (end - begin));

        begin = System.currentTimeMillis();
        for (int i = 0; i < 1000; i++) {
            h.invert();
        }
        end = System.currentTimeMillis();
        System.out.println("h invert:  " + (end - begin));

        begin = System.currentTimeMillis();
        for (int i = 0; i < 1000; i++) {
            h.powZn(one.negate());
        }
        end = System.currentTimeMillis();
        System.out.println("h pown negate:  " + (end - begin));

        begin = System.currentTimeMillis();
        for (int i = 0; i < 1000; i++) {
            t.powZn(r);
        }
        end = System.currentTimeMillis();
        System.out.println("t pown:  " + (end - begin));

        begin = System.currentTimeMillis();
        for (int i = 0; i < 1000; i++) {
            t.invert();
        }
        end = System.currentTimeMillis();
        System.out.println("t invert:  " + (end - begin));

        begin = System.currentTimeMillis();
        for (int i = 0; i < 1000; i++) {
            t.powZn(one.negate());
        }
        end = System.currentTimeMillis();
        System.out.println("t pown negate:  " + (end - begin));

    }

    public void testLSSSwithOneAttr() throws PolicySyntaxException, UnsatisfiedAccessControlException {
        Pairing pairing = PairingFactory.getPairing("params/MNT224.properties");
        AccessControlEngine accessControlEngine = LSSSLW10Engine.getInstance();
        String accessPolicy = "one";
//        String accessPolicy = "haha and heihei";
        int[][] accessPolicyIntArrays = ParserUtils.GenerateAccessPolicy(accessPolicy);
        String[] attrs = ParserUtils.GenerateRhos(accessPolicy);
        AccessControlParameter accessControlParameter = accessControlEngine.generateAccessControl(accessPolicyIntArrays, attrs);
        Element s = pairing.getZr().newRandomElement().getImmutable();
        Map<String, Element> lambdas = accessControlEngine.secretSharing(pairing, s, accessControlParameter);
        String[] S = {"one"};
        Map<String, Element> omega = accessControlEngine.reconstructOmegas(pairing, S, accessControlParameter);
        String accessPolicyq = "one";
    }

    public void test_ElementSize() throws IOException {
        Pairing pairing = PairingFactory.getPairing("params/MNT224.properties");
        List<byte[]> t1 = new ArrayList<>();
        Element[] t2 = new Element[10];
        byte[][] bytet2 = new byte[10][];
        for (int i = 0; i < 10; i++) {

            t2[i] = pairing.getG1().newRandomElement().getImmutable();
            t1.add(t2[i].toBytes());
            bytet2[i] = t2[i].toBytes();
        }
        int l1 = PairingUtils.SerCipherParameter(bytet2).length;
        int l11 = PairingUtils.SerCipherParameter(t1).length;
        t1.set(0,null);
        t1.set(1,null);
        t2[0]=null;
        t2[1]=null;
        bytet2[0] = null;
        bytet2[0] = null;
        int l2 = PairingUtils.SerCipherParameter(bytet2).length;
        int l22 = PairingUtils.SerCipherParameter(t1).length;
      int x=2;
    }

    public void testR(){
        Random random = new Random();

        Set s = new HashSet();
        int i= 0;
        int j=0;
        while (true){
            j++;
            System.out.println("j :  " + j);
            int x = random.nextInt(10);
            if (!s.contains(x)){
                s.add(x);
                i++;
            }
            if(i==10){
                break;
            }
        }
        System.out.println("final j :  " + j);
    }
}

package test.finalTest.EQS;

import basic.AAEQ.AAEQ;
import basic.ExcelUtil;
import basic.PairingUtils;
import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Pairing;
import it.unisa.dia.gas.plaf.jpbc.pairing.PairingFactory;
import junit.framework.TestCase;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

public class AAEQTest extends TestCase {
    private static final String default_path = "benchmarks/mytest/AAEQ/";
    Integer SIZE = 30;
    //time
    long[] sigKeyGenTime;
    long[] sigTime;
    long[] sanTime;
    long[] aggTime;

    long[] verifyTime;
    //size
    long[] pubKeySize;
    long[] sigKeySize;
    long[] sigSize;


    Pairing pairing;
    String[] param = new String[]{"MNT159", "MNT224"};

    Integer roundNum = 1;
    Map<Integer, ArrayList<Element>> Mi;

    AAEQ aaeq;

    public void testMsgChange() {
        Integer maxMsgNum = 10;
        for (int j = 0; j < param.length; j++) {
            createRecord();
            pairing = PairingFactory.getPairing("params/" + param[j] + ".properties");
            aaeq = new AAEQ();
            for (int i = 0; i < maxMsgNum; i++) {
                one_type_msg(i, roundNum,(i + 1) * 5);
                System.out.println("=========================  " + i + " ========================");
            }
            String[] title = new String[maxMsgNum + 1];
            title[0] = "msgNum";
            for (int i = 1; i < title.length; i++) {
                title[i] = String.valueOf(i * 5);
            }
            String fileName = default_path + "computer_AAEQ_msg_" + param[j] + ".xls";
            writeResultToExcel(maxMsgNum, roundNum, fileName, "AAEQ", title);
        }
    }

    public void testAttrChange() {
        Integer maxAttrNum = 10;
        for (int j = 0; j < param.length; j++) {
            createRecord();
            pairing = PairingFactory.getPairing("params/" + param[j] + ".properties");
            aaeq = new AAEQ();
            for (int i = 0; i < maxAttrNum; i++) {
                one_type_attr(i, roundNum,10,(i + 1) * 1);
                System.out.println("=========================  " + i + " ========================");
            }
            String[] title = new String[maxAttrNum + 1];
            title[0] = "attrNum";
            for (int i = 1; i < title.length; i++) {
                title[i] = String.valueOf(i * 1);
            }
            String fileName = default_path + "computer_AAEQ_attr_" + param[j] + ".xls";
            writeResultToExcel(maxAttrNum, roundNum, fileName, "AAEQ", title);
        }
    }

    public void one_type_attr(int index, int roundNum, int msgLen, int attrNum) {
        Element g = pairing.getG1().newRandomElement().getImmutable();
        Element h = pairing.getG2().newRandomElement().getImmutable();
        String[] U = new String[attrNum];
        for(int i=0;i<attrNum;i++){
            U[i]=String.valueOf(600+i);
        }
        ArrayList<Element> M = new ArrayList<>();
        for (int i= 0; i < msgLen; i++) {
            M.add(pairing.getG1().newRandomElement().getImmutable());
        }
        aaeq.Setup(pairing, g, h, U, 3, msgLen);
        Map<String, Element[]> mpk = aaeq.mpk;
        Map<String, Element[]> msk = aaeq.msk;
        pubKeySize[index] = aaeq.getLen(mpk)*roundNum;
        try {
            for (int k = 0; k < roundNum; k++) {
                long begin = System.currentTimeMillis();
                int tmpsize=0;
                Map<String, Element[]> skAttr = new HashMap<>();
                for(int i=0;i<U.length;i++){
                    Element[] skAttr1 = aaeq.KGen(msk, U[i]);
                    tmpsize+=aaeq.getLength(skAttr1);
                    skAttr.put(U[i],skAttr1);
                }

                long end = System.currentTimeMillis();
                sigKeyGenTime[index] += end - begin;
                sigKeySize[index] += tmpsize;

                Element y = pairing.getZr().newRandomElement().getImmutable();
                begin = System.currentTimeMillis();
                Map<String, Element[]> sigma = new HashMap<>();
                tmpsize=0;
                for (int i=0;i<U.length;i++){
                    Element[] sigma1 = aaeq.Sign(skAttr.get(U[i]), U[i], M,y);
                    sigma.put(U[i],sigma1);
                    tmpsize+=aaeq.getLength(sigma1);
                }
                end = System.currentTimeMillis();
                sigTime[index] += end - begin;
                sigSize[index] += tmpsize;

                begin = System.currentTimeMillis();
                Element[] sigmaA = aaeq.Agg(mpk,sigma,U);
                end = System.currentTimeMillis();
                aggTime[index] += end - begin;

                begin = System.currentTimeMillis();
                Boolean res3 = aaeq.Verify(mpk, U,sigmaA,M);
                end = System.currentTimeMillis();
                verifyTime[index] += end - begin;

                Element mu = pairing.getZr().newRandomElement().getImmutable();
                ArrayList<Element> Mp = aaeq.msgGhg(M,mu);
                begin = System.currentTimeMillis();
                Element[] sigma1P = aaeq.ChgRep(M, sigmaA, mu);
                end = System.currentTimeMillis();
                sanTime[index] += end - begin;

//                begin = System.currentTimeMillis();
//                Boolean res1 = aaeq.Verify(mpk, new String[]{"1"}, sigma1P, Mp);
//                end = System.currentTimeMillis();
//                verifyTime[index] += end - begin;
            }
        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    public void one_type_msg(int index, int roundNum,  int msgLen) {
        Element g = pairing.getG1().newRandomElement().getImmutable();
        Element h = pairing.getG2().newRandomElement().getImmutable();
        String[] U = new String[]{"1"};
        ArrayList<Element> M = new ArrayList<>();
        for (int i= 0; i < msgLen; i++) {
            M.add(pairing.getG1().newRandomElement().getImmutable());
        }
        aaeq.Setup(pairing, g, h, U, 3, msgLen);
        Map<String, Element[]> mpk = aaeq.mpk;
        Map<String, Element[]> msk = aaeq.msk;
        pubKeySize[index] = aaeq.getLen(mpk)*roundNum;
        try {
            for (int k = 0; k < roundNum; k++) {
                long begin = System.currentTimeMillis();
                Element[] skAttr1 = aaeq.KGen(msk, "1");
                long end = System.currentTimeMillis();
                sigKeyGenTime[index] += end - begin;
                sigKeySize[index] += aaeq.getLength(skAttr1);

                begin = System.currentTimeMillis();
                Element[] sigma1 = aaeq.Sign(skAttr1, "1", M);
                end = System.currentTimeMillis();
                sigTime[index] += end - begin;
                sigSize[index] += aaeq.getLength(sigma1);

                Element mu = pairing.getZr().newRandomElement().getImmutable();
                ArrayList<Element> Mp = aaeq.msgGhg(M,mu);
                begin = System.currentTimeMillis();
                Element[] sigma1P = aaeq.ChgRep(M, sigma1, mu);
                end = System.currentTimeMillis();
                sanTime[index] += end - begin;

                begin = System.currentTimeMillis();
                Boolean res1 = aaeq.Verify(mpk, new String[]{"1"}, sigma1P, Mp);
                end = System.currentTimeMillis();
                verifyTime[index] += end - begin;
            }
        } catch (Exception e) {
            e.printStackTrace();
        }
    }


    public void createRecord() {
        sigKeyGenTime = new long[SIZE];
        sigTime = new long[SIZE];
        sanTime = new long[SIZE];
        aggTime = new long[SIZE];
        verifyTime = new long[SIZE];
        //size
        sigKeySize = new long[SIZE];
        pubKeySize = new long[SIZE];
        sigSize = new long[SIZE];

    }

    public void writeResultToExcel(int num, int roundNum, String fileName, String sheetName, String[] title) {
        Map<String, long[]> datatmp = new HashMap<>();
        datatmp.put("sigKeyGenTime ", sigKeyGenTime);
        datatmp.put("sigTime", sigTime);
        datatmp.put("sanTime", sanTime);
        datatmp.put("aggTime", aggTime);

        datatmp.put("verifyTime ", verifyTime);
        datatmp.put("sigKeySize ", sigKeySize);
        datatmp.put("pubKeySize ", pubKeySize);
        datatmp.put("sigSize", sigSize);

        List<List<String>> data = new ArrayList<>();
        for (String x : datatmp.keySet()) {
            List<String> li = new ArrayList<>();
            li.add(x);
            long[] tmp = datatmp.get(x);
            for (int i = 0; i < num; i++) {
                li.add(String.valueOf(tmp[i] / roundNum));
            }
            data.add(li);
        }
        ExcelUtil excelUtil = new ExcelUtil();
        excelUtil.writeToExcel(data, fileName, sheetName, title);
    }
}

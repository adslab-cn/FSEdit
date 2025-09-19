package test.finalTest.EQS;

import basic.AAEQ.EQS;
import basic.ExcelUtil;
import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Pairing;
import it.unisa.dia.gas.plaf.jpbc.pairing.PairingFactory;
import junit.framework.TestCase;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

public class EQSTest extends TestCase {
    private static final String default_path = "benchmarks/mytest/EQS/";
    Integer SIZE = 30;
    //time
    long[] sigKeyGenTime;
    long[] sigTime;
    long[] sanTime;

    long[] verifyTime;
    //size
    long[] pubKeySize;
    long[] sigKeySize;
    long[] sigSize;

    String[] param = new String[]{"MNT159", "MNT224"};
    Pairing pairing;
    Integer roundNum = 10;
    EQS engin;

    public void testMsgChange() {
        Integer maxMsgNum = 10;
        for (int j = 0; j < param.length; j++) {
            createRecord();
            pairing = PairingFactory.getPairing("params/" + param[j] + ".properties");
            engin = new EQS();
            for (int i = 0; i < maxMsgNum; i++) {
                one_type_msg(i, roundNum,(i + 1) * 5);
                System.out.println("=========================  " + i + " ========================");
            }
            String[] title = new String[maxMsgNum + 1];
            title[0] = "msgNum";
            for (int i = 1; i < title.length; i++) {
                title[i] = String.valueOf(i * 1);
            }
            String fileName = default_path + "computer_EQS_msg_" + param[j] + ".xls";
            writeResultToExcel(maxMsgNum, roundNum, fileName, "EQS", title);
        }
    }


    public void one_type_msg(int index, int roundNum,  int msgLen) {
        Element g = pairing.getG1().newRandomElement().getImmutable();
        Element h = pairing.getG2().newRandomElement().getImmutable();

        ArrayList<Element> M = new ArrayList<>();
        for (int i= 0; i < msgLen; i++) {
            M.add(pairing.getG1().newRandomElement().getImmutable());
        }
        engin.Setup(pairing, g, h, msgLen);
        Element[] mpk = engin.mpk;
        Element[]msk = engin.msk;
        try {
            for (int k = 0; k < roundNum; k++) {
                pubKeySize[index] += engin.getLength(mpk);
                long begin = System.currentTimeMillis();
//                Element[] skAttr1 = aaeq.KGen(msk, "1");
                long end = System.currentTimeMillis();
                sigKeyGenTime[index] += end - begin;
                sigKeySize[index] += engin.getLength(msk);

                begin = System.currentTimeMillis();
                Element[] sigma1 = engin.Sign(msk, M);
                end = System.currentTimeMillis();
                sigTime[index] += end - begin;
                sigSize[index] += engin.getLength(sigma1);

                Element mu = pairing.getZr().newRandomElement().getImmutable();
                ArrayList<Element> Mp = engin.msgGhg(M,mu);
                begin = System.currentTimeMillis();
                Element[] sigma1P = engin.ChgRep(M, sigma1, mu);
                end = System.currentTimeMillis();
                sanTime[index] += end - begin;

                begin = System.currentTimeMillis();
                Boolean res1 = engin.Verify(mpk, sigma1P, Mp);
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
        datatmp.put("sanTime ", sanTime);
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

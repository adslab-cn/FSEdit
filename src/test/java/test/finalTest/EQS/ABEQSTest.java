package test.finalTest.EQS;

import fsedit.aeq.*;
import basic.ExcelUtil;
import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Pairing;
import it.unisa.dia.gas.plaf.jpbc.pairing.PairingFactory;
import junit.framework.TestCase;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

public class ABEQSTest extends TestCase {
    private static final String default_path = "benchmarks/mytest/ABEQS/";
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

    Pairing pairing;
    String[] param = new String[]{"MNT159", "MNT224"};

    Integer roundNum = 1;
    Map<Integer, ArrayList<Element>> Mi;

    AEQ_G2Msg engin;
    AEQ aeq;
    public void testMsgChange() {
        Integer maxMsgNum = 10;
        for (int j = 0; j < param.length; j++) {
            createRecord();
            pairing = PairingFactory.getPairing("params/" + param[j] + ".properties");
            engin = new AEQ_G2Msg();
            for (int i = 0; i < maxMsgNum; i++) {
                one_type_msg(i, roundNum,(i + 1) * 10);
                System.out.println("=========================  " + i + " ========================");
            }
            String[] title = new String[maxMsgNum + 1];
            title[0] = "msgNum";
            for (int i = 1; i < title.length; i++) {
                title[i] = String.valueOf(i * 1);
            }
            String fileName = default_path + "computer_ABEQS_msg_" + param[j] + ".xls";
            writeResultToExcel(maxMsgNum, roundNum, fileName, "ABEQS", title);
        }
    }

    public void testAttrChange() {
        Integer maxAttrNum = 10;
        for (int j = 0; j < param.length; j++) {
            createRecord();
            pairing = PairingFactory.getPairing("params/" + param[j] + ".properties");
            engin = new AEQ_G2Msg();
            for (int i = 0; i < maxAttrNum; i++) {
                one_type_attr(i, roundNum,10,(i + 1) * 1);
                System.out.println("=========================  " + i + " ========================");
            }
            String[] title = new String[maxAttrNum + 1];
            title[0] = "attrNum";
            for (int i = 1; i < title.length; i++) {
                title[i] = String.valueOf(i * 1);
            }
            String fileName = default_path + "computer_ABEQS_attr_" + param[j] + ".xls";
            writeResultToExcel(maxAttrNum, roundNum, fileName, "ABEQS", title);
        }
    }
    public void testAttrChange_G1() {
        Integer maxAttrNum = 10;
        for (int j = 0; j < param.length; j++) {
            createRecord();
            pairing = PairingFactory.getPairing("params/" + param[j] + ".properties");
            aeq = new AEQ();
            for (int i = 0; i < maxAttrNum; i++) {
                one_type_attrG1(i, roundNum,10,(i + 1) * 1);
                System.out.println("=========================  " + i + " ========================");
            }
            String[] title = new String[maxAttrNum + 1];
            title[0] = "attrNum";
            for (int i = 1; i < title.length; i++) {
                title[i] = String.valueOf(i * 1);
            }
            String fileName = default_path + "computer_ABEQS_attrG1_" + param[j] + ".xls";
            writeResultToExcel(maxAttrNum, roundNum, fileName, "ABEQS", title);
        }
    }

    public void testMsgChange_G1() {
        Integer maxMsgNum = 10;
        for (int j = 0; j < param.length; j++) {
            createRecord();
            pairing = PairingFactory.getPairing("params/" + param[j] + ".properties");
            aeq = new AEQ();
            for (int i = 0; i < maxMsgNum; i++) {
                one_type_msgG1(i, roundNum,(i + 1) * 5);
                System.out.println("=========================  " + i + " ========================");
            }
            String[] title = new String[maxMsgNum + 1];
            title[0] = "msgNum";
            for (int i = 1; i < title.length; i++) {
                title[i] = String.valueOf(i * 5);
            }
            String fileName = default_path + "computer_ABEQS_msgG1_" + param[j] + ".xls";
            writeResultToExcel(maxMsgNum, roundNum, fileName, "ABEQS", title);
        }
    }

    public void one_type_msg(int index, int roundNum,  int msgLen) {
        Element g = pairing.getG1().newRandomElement().getImmutable();
        Element h = pairing.getG2().newRandomElement().getImmutable();

        ArrayList<Element> M = new ArrayList<>();
        for (int i= 0; i < msgLen; i++) {
            M.add(pairing.getG2().newRandomElement().getImmutable());
        }
        String[] U=new String[]{"1"};
        String[] R=new String[]{"1"};
        AEQMasterPublicKey aeqMasterPublicKey = engin.setup(pairing,U,msgLen, g, h);
        AEQPublicKey spk=aeqMasterPublicKey.getPk();
        Map<String,Element[]> ssk=aeqMasterPublicKey.getSsk();
        pubKeySize[index] = spk.getLen()*roundNum;
        try {
            for (int k = 0; k < roundNum; k++) {
                long begin = System.currentTimeMillis();
                AEQSignKey rk = engin.keygen(spk,ssk,R);
                long end = System.currentTimeMillis();
                sigKeyGenTime[index] += end - begin;
                sigKeySize[index] += rk.getLen();

                begin = System.currentTimeMillis();
                AEQSignature u = engin.sign(spk,rk,M);
                end = System.currentTimeMillis();
                sigTime[index] += end - begin;
                sigSize[index] += u.getLen();

                Element mu = pairing.getZr().newRandomElement().getImmutable();
                ArrayList<Element> Mp = engin.msgGhg(M,mu);
                begin = System.currentTimeMillis();
                AEQSignature uChg = engin.chgrep(spk, u, mu);
                uChg.setM(Mp);
                end = System.currentTimeMillis();
                sanTime[index] += end - begin;

                begin = System.currentTimeMillis();
                Boolean res1 = engin.verify(spk,R,u);
                end = System.currentTimeMillis();
                verifyTime[index] += end - begin;
            }
        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    public void one_type_msgG1(int index, int roundNum,  int msgLen) {
        Element g = pairing.getG1().newRandomElement().getImmutable();
        Element h = pairing.getG2().newRandomElement().getImmutable();

        ArrayList<Element> M = new ArrayList<>();
        for (int i= 0; i < msgLen; i++) {
            M.add(pairing.getG1().newRandomElement().getImmutable());
        }
        String[] U=new String[]{"1"};
        String[] R=new String[]{"1"};
        AEQMasterPublicKey aeqMasterPublicKey = aeq.setup(pairing,U,msgLen, g, h);
        AEQPublicKey spk=aeqMasterPublicKey.getPk();
        Map<String,Element[]> ssk=aeqMasterPublicKey.getSsk();
        pubKeySize[index] = spk.getLen()*roundNum;
        try {
            for (int k = 0; k < roundNum; k++) {
                long begin = System.currentTimeMillis();
                AEQSignKey rk = aeq.keygen(spk,ssk,R);
                long end = System.currentTimeMillis();
                sigKeyGenTime[index] += end - begin;
                sigKeySize[index] += rk.getLen();

                begin = System.currentTimeMillis();
                AEQSignature u = aeq.sign(spk,rk,M);
                end = System.currentTimeMillis();
                sigTime[index] += end - begin;
                sigSize[index] += u.getLen();

                Element mu = pairing.getZr().newRandomElement().getImmutable();
                ArrayList<Element> Mp = aeq.msgGhg(M,mu);
                begin = System.currentTimeMillis();
                AEQSignature uChg = aeq.chgrep(spk, u, mu);
                uChg.setM(Mp);
                end = System.currentTimeMillis();
                sanTime[index] += end - begin;

                begin = System.currentTimeMillis();
                Boolean res1 = aeq.verify(spk,R,u);
                end = System.currentTimeMillis();
                verifyTime[index] += end - begin;
            }
        } catch (Exception e) {
            e.printStackTrace();
        }
    }


    public void one_type_attr(int index, int roundNum,  int msgLen,int attrNum) {
        Element g = pairing.getG1().newRandomElement().getImmutable();
        Element h = pairing.getG2().newRandomElement().getImmutable();

        ArrayList<Element> M = new ArrayList<>();
        for (int i= 0; i < msgLen; i++) {
            M.add(pairing.getG2().newRandomElement().getImmutable());
        }
        String[] U=new String[attrNum];
        String[] R=new String[attrNum];
        for(int i=0;i<attrNum;i++){
            U[i]=String.valueOf(600+i);
            R[i]=String.valueOf(600+i);
        }

        AEQMasterPublicKey aeqMasterPublicKey = engin.setup(pairing,U,msgLen, g, h);
        AEQPublicKey spk=aeqMasterPublicKey.getPk();
        Map<String,Element[]> ssk=aeqMasterPublicKey.getSsk();
        pubKeySize[index] = spk.getLen()*roundNum;
        try {
            for (int k = 0; k < roundNum; k++) {
                long begin = System.currentTimeMillis();
                AEQSignKey rk = engin.keygen(spk,ssk,R);
                long end = System.currentTimeMillis();
                sigKeyGenTime[index] += end - begin;
                sigKeySize[index] += rk.getLen();

                begin = System.currentTimeMillis();
                AEQSignature u = engin.sign(spk,rk,M);
                end = System.currentTimeMillis();
                sigTime[index] += end - begin;
                sigSize[index] += u.getLen();

                Element mu = pairing.getZr().newRandomElement().getImmutable();
                ArrayList<Element> Mp = engin.msgGhg(M,mu);
                begin = System.currentTimeMillis();
                AEQSignature uChg = engin.chgrep(spk, u, mu);
                uChg.setM(Mp);
                end = System.currentTimeMillis();
                sanTime[index] += end - begin;

                begin = System.currentTimeMillis();
                Boolean res1 = engin.verify(spk,R,u);
                end = System.currentTimeMillis();
                verifyTime[index] += end - begin;
            }
        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    public void one_type_attrG1(int index, int roundNum,  int msgLen,int attrNum) {
        Element g = pairing.getG1().newRandomElement().getImmutable();
        Element h = pairing.getG2().newRandomElement().getImmutable();

        ArrayList<Element> M = new ArrayList<>();
        for (int i= 0; i < msgLen; i++) {
            M.add(pairing.getG1().newRandomElement().getImmutable());
        }
        String[] U=new String[attrNum];
        String[] R=new String[attrNum];
        for(int i=0;i<attrNum;i++){
            U[i]=String.valueOf(600+i);
            R[i]=String.valueOf(600+i);
        }

        AEQMasterPublicKey aeqMasterPublicKey = aeq.setup(pairing,U,msgLen, g, h);
        AEQPublicKey spk=aeqMasterPublicKey.getPk();
        Map<String,Element[]> ssk=aeqMasterPublicKey.getSsk();
        pubKeySize[index] = spk.getLen()*roundNum;
        try {
            for (int k = 0; k < roundNum; k++) {
                long begin = System.currentTimeMillis();
                AEQSignKey rk = aeq.keygen(spk,ssk,R);
                long end = System.currentTimeMillis();
                sigKeyGenTime[index] += end - begin;
                sigKeySize[index] += rk.getLen();

                begin = System.currentTimeMillis();
                AEQSignature u = aeq.sign(spk,rk,M);
                end = System.currentTimeMillis();
                sigTime[index] += end - begin;
                sigSize[index] += u.getLen();

                Element mu = pairing.getZr().newRandomElement().getImmutable();
                ArrayList<Element> Mp = aeq.msgGhg(M,mu);
                begin = System.currentTimeMillis();
                AEQSignature uChg = aeq.chgrep(spk, u, mu);
                uChg.setM(Mp);
                end = System.currentTimeMillis();
                sanTime[index] += end - begin;

                begin = System.currentTimeMillis();
                Boolean res1 = aeq.verify(spk,R,u);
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

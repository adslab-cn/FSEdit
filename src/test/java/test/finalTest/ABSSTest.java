package test.finalTest;

import abss.ABSS;
import abss.ABSSPublicParam;
import abss.ABSSSigKeyPair;
import abss.ABSSSignature;
import abss.cpabe.CPABE_BSWAttributeKey;
import basic.ExcelUtil;
import basic.PairingUtils;
import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Pairing;
import it.unisa.dia.gas.jpbc.PairingParameters;
import it.unisa.dia.gas.plaf.jpbc.pairing.PairingFactory;
import junit.framework.TestCase;

import java.util.*;

/**
 * used for test TDSC_MSP
 */
public class ABSSTest extends TestCase {
    private static final String default_path = "benchmarks/mytest/ABSS/";
    String CHARSET_NAME = "UTF-8";
    Integer SIZE = 30;
    //time
    long[] sigKeyGenTime;
    long[] sanKeyGenTime;
    long[] sigTime;
    long[] sigTime_abe;
    long[] sigTime_abs;
    long[] sigTime_eqs;
    long[] sigTime_bls;
    long[] sanTime;
    long[] sanTime_verify;
    long[] sanTime_abeDec;
    long[] sanTime_abe;
    long[] sanTime_abs;
    long[] sanTime_eqs;
    long[] sanTime_bls;
    long[] verifyTime;
    long[] verifyTime_abs;
    long[] verifyTime_eqs;
    long[] verifyTime_bls;
    //size
    long[] sigKeySize;
    long[] sanKeySize;
    long[] sigSize;
    long[] sanSize;

    String[] signAttr;
    String[] sanAttr;
    String policys;

    List<String> totalMsg;
    List<byte[]> totalMsgByte;
    Integer roundNum = 10;
    String[] param = new String[]{"SS512", "SS768"};
    //test the attribute change
    public byte[] get20byte() {
        byte[] bytes = new byte[20];
        for (int i = 0; i < 20; i++) {
            bytes[i] = (byte) 0x61;
        }
        return bytes;
    }

    Pairing pairing;
    public void testAttrChange() {
        for (int j = 0; j < param.length; j++) {
            createRecord();
            pairing = PairingFactory.getPairing("params/" + param[j] + ".properties");
            Integer maxAttrNum = 10;
            for (int i = 0; i < 100; i++) {
                byte[] bytes = get20byte();
                totalMsgByte.add(bytes);
                totalMsg.add(String.valueOf(bytes));
            }
            for (int i = 0; i < maxAttrNum; i++) {
                one_type_attr(i, (i + 1) * 5, roundNum, 100);
                System.out.println("=========================  " + i + " ========================");
            }
            String[] title = new String[maxAttrNum + 1];
            title[0] = "attrNum";
            for (int i = 1; i < title.length; i++) {
                title[i] = String.valueOf(i * 5);
            }
            String fileName = default_path + "computer_ABSS_attr_" + param[j] + ".xls";
            writeResultToExcel(maxAttrNum, roundNum, fileName, "ABSS", title);
        }
    }
    //test the L change
    public void testMsgNumChange() {
        for (int j = 0; j < param.length; j++) {
            createRecord();
            pairing = PairingFactory.getPairing("params/" + param[j] + ".properties");
            Integer maxMsgNum = 10;
            for (int i = 0; i < 1000; i++) {
                byte[] bytes = get20byte();
                totalMsgByte.add(bytes);
                totalMsg.add(String.valueOf(bytes));
            }
            for (int i = 0; i < maxMsgNum; i++) {
                one_type_attr(i, 5, roundNum, (i + 1) * 100);
                System.out.println("=========================  " + i + " ========================");
            }
            String[] title = new String[maxMsgNum + 1];
            title[0] = "msgNum";
            for (int i = 1; i < title.length; i++) {
                title[i] = String.valueOf(i * 100);
            }
            String fileName = default_path + "computer_ABSS_msgNum_" + param[j] + ".xls";
            writeResultToExcel(maxMsgNum, roundNum, fileName, "ABSS", title);
        }
    }
    public void testSanitizeBlockChange() {
        for(int j = 0; j < param.length; j++){
            createRecord();
            pairing = PairingFactory.getPairing("params/" + param[j] + ".properties");
            Integer sanBlock = 10;
            for (int i = 0; i < 100; i++) {
                byte[] bytes = get20byte();
                totalMsgByte.add(bytes);
                totalMsg.add(String.valueOf(bytes));
            }
            for (int i = 0; i < sanBlock; i++) {
                one_sanitize(i,  5, roundNum, 100,i+1);
                System.out.println("=========================  " + i + " ========================");
            }
            String[] title = new String[sanBlock + 1];
            title[0] = "sanBlock";
            for (int i = 1; i < title.length; i++) {
                title[i] = String.valueOf(i );
            }
            String fileName = default_path + "computer_ABSS_sanBlock_" + param[j] + ".xls";
            writeResultToExcel(sanBlock, roundNum, fileName, "ABSS", title);
        }

    }

    public void one_sanitize(int index, int attrNum, int roundNum, int msgLen, int sanBlock) {
        getAttrs(attrNum);
        List<byte[]> msgByte = totalMsgByte.subList(0, msgLen);
        List<String> msg = totalMsg.subList(0, msgLen);
        int amLength = msgLen / 10;
        List<Integer> am = new ArrayList<>();
        for (int i = 0; i < amLength; i++) {
            am.add(i);
        }
        int dmLength = (amLength / 10) * sanBlock;
        List<Integer> dm = new ArrayList<>();
        for (int i = 0; i < dmLength; i++) {
            dm.add(i);
        }
        List<byte[]> msgByteChg = new ArrayList<>(msgByte);
        for (int i = 0; i < dmLength; i++) {
            byte[] tmp = msgByteChg.get(i);
            tmp[1] = (byte) 0x63;
            msgByteChg.set(dm.get(i), tmp);
        }
        ABSS abss = new ABSS();
        ABSSPublicParam pp = abss.setup(pairing);
        try {
            long begin = System.currentTimeMillis();
            ABSSSigKeyPair sigKeyPair = abss.sigKey(pp);
            long end = System.currentTimeMillis();
            sigKeyGenTime[index] += 0;
            sigKeySize[index] += 0;//PairingUtils.SerCipherParameter(sigKeyPair.getSk()).length;
            begin = System.currentTimeMillis();
            CPABE_BSWAttributeKey sankey = abss.sanKey(pp, sanAttr);
            end = System.currentTimeMillis();
            sanKeyGenTime[index] += 0;
            sanKeySize[index] += 0;//PairingUtils.SerCipherParameter(sankey).length;
            begin = System.currentTimeMillis();
            ABSSSignature signature = abss.sign(pp, sigKeyPair.getSk(), msgByte, am, policys);
            end = System.currentTimeMillis();
            sigTime[index] += 0;
            sigSize[index] += 0;//PairingUtils.SerCipherParameter(signature).length;
            for (int k = 0; k < roundNum; k++) {
                begin = System.currentTimeMillis();
//                Boolean res = abss.verify(pp, sigKeyPair.getPk(), signature);
                ABSSSignature signatureChg = abss.sanitize(pp, sankey, signature, msgByteChg, dm);
                end = System.currentTimeMillis();
                sanTime[index] += end - begin;
                sanSize[index] += PairingUtils.SerCipherParameter(signatureChg).length;
                begin = System.currentTimeMillis();
                Boolean res1 = abss.verify(pp, sigKeyPair.getPk(), signatureChg);
                end = System.currentTimeMillis();
                verifyTime[index] += end-begin;
            }
        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    public void one_type_attr(int index, int attrNum, int roundNum, int msgLen) {
        Pairing pairing = PairingFactory.getPairing("params/SS1024.properties");
        getAttrs(attrNum);
        List<byte[]> msgByte = totalMsgByte.subList(0, msgLen);
        List<String> msg = totalMsg.subList(0, msgLen);
        int amLength = msgLen / 10;
        List<Integer> am = new ArrayList<>();
        for (int i = 0; i < amLength; i++) {
            am.add(i);
        }
        int dmLength = amLength / 10;
        List<Integer> dm = new ArrayList<>();
        for (int i = 0; i < dmLength; i++) {
            dm.add(i);
        }
        List<byte[]> msgByteChg = new ArrayList<>(msgByte);
        for (int i = 0; i < dmLength; i++) {
            byte[] tmp = msgByteChg.get(i);
            tmp[1] = (byte) 0x63;
            msgByteChg.set(dm.get(i), tmp);
        }
        ABSS abss = new ABSS();
        ABSSPublicParam pp = abss.setup(pairing);
        try {
            for (int k = 0; k < roundNum; k++) {
                long begin = System.currentTimeMillis();
                ABSSSigKeyPair sigKeyPair = abss.sigKey(pp);
                long end = System.currentTimeMillis();
                sigKeyGenTime[index] += end - begin;
                sigKeySize[index] += PairingUtils.SerCipherParameter(sigKeyPair.getSk()).length;
                begin = System.currentTimeMillis();
                CPABE_BSWAttributeKey sankey = abss.sanKey(pp, sanAttr);
                end = System.currentTimeMillis();
                sanKeyGenTime[index] += end - begin;
                sanKeySize[index] += PairingUtils.SerCipherParameter(sankey).length;
                begin = System.currentTimeMillis();
                ABSSSignature signature = abss.sign(pp, sigKeyPair.getSk(), msgByte, am, policys);
                end = System.currentTimeMillis();
                sigTime[index] += end - begin;
                sigSize[index] += PairingUtils.SerCipherParameter(signature).length;
                begin = System.currentTimeMillis();
//                Boolean res = abss.verify(pp, sigKeyPair.getPk(), signature);
                ABSSSignature signatureChg = abss.sanitize(pp, sankey, signature, msgByteChg, dm);
                end = System.currentTimeMillis();
                sanTime[index] += end - begin;
                sanSize[index] += PairingUtils.SerCipherParameter(signatureChg).length;
                begin = System.currentTimeMillis();
                Boolean res1 = abss.verify(pp, sigKeyPair.getPk(), signatureChg);
                end = System.currentTimeMillis();
                verifyTime[index] += end - begin;
            }
        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    /**
     * @param num       the number of column in xls
     * @param roundNum  Number of repeated runs
     * @param fileName
     * @param sheetName
     * @param title
     */
    public void writeResultToExcel(int num, int roundNum, String fileName, String sheetName, String[] title) {
        Map<String, long[]> datatmp = new HashMap<>();
        datatmp.put("sigKeyGenTime ", sigKeyGenTime);
        datatmp.put("sanKeyGenTime", sanKeyGenTime);
        datatmp.put("sigTime", sigTime);
        datatmp.put("sanTime ", sanTime);
        datatmp.put("verifyTime ", verifyTime);
        datatmp.put("sigKeySize ", sigKeySize);
        datatmp.put("sanKeySize ", sanKeySize);
        datatmp.put("sigSize", sigSize);
        datatmp.put("sanSize ", sanSize);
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

    public void getAttrs(Integer num) {
        String[] sanAttrsTmp = new String[num];
        String policy = "";
        for (int i = 0; i < num - 1; i++) {
            sanAttrsTmp[i] = String.valueOf(200 + i);

            policy += sanAttrsTmp[i] + " and ";
        }
        sanAttrsTmp[num - 1] = String.valueOf(200 + num - 1);
        policy += String.valueOf(200 + num - 1);
        sanAttr = sanAttrsTmp;
        policys = policy;
    }

    public void createRecord() {
        sigKeyGenTime = new long[SIZE];
        sanKeyGenTime = new long[SIZE];
        sigTime = new long[SIZE];
        sigTime_abe = new long[SIZE];
        sigTime_abs = new long[SIZE];
        sigTime_eqs = new long[SIZE];
        sigTime_bls = new long[SIZE];
        sanTime = new long[SIZE];
        sanTime_verify = new long[SIZE];
        sanTime_abeDec = new long[SIZE];
        sanTime_abe = new long[SIZE];
        sanTime_abs = new long[SIZE];
        sanTime_eqs = new long[SIZE];
        sanTime_bls = new long[SIZE];
        verifyTime = new long[SIZE];
        verifyTime_abs = new long[SIZE];
        verifyTime_eqs = new long[SIZE];
        verifyTime_bls = new long[SIZE];
        //size
        sigKeySize = new long[SIZE];
        sanKeySize = new long[SIZE];
        sigSize = new long[SIZE];
        sanSize = new long[SIZE];


        String[] signAttr;
        String[] sanAttr;
        String policys;

        totalMsg = new ArrayList<>();
        totalMsgByte = new ArrayList<byte[]>();
    }
}

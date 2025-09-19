package test.finalTest;

import basic.ExcelUtil;
import basic.PairingUtils;
import com.sun.deploy.util.StringUtils;
import it.unisa.dia.gas.jpbc.Pairing;
import it.unisa.dia.gas.jpbc.PairingParameters;
import it.unisa.dia.gas.plaf.jpbc.pairing.PairingFactory;
import junit.framework.TestCase;
import fceds.FCEDS.*;

import java.util.*;

/**
 * used for test TDSC_MSP
 */
public class TDSC_MSPTest extends TestCase {
    private static final String default_path = "benchmarks/mytest/TDSC/";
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
    long[] pubKeySize;
    long[] pubKeySize_ABE;
    long[] pubKeySize_TABS;
    long[] sigKeySize;
    long[] sigKeySize_EQS;
    long[] sigKeySize_TABS;
    long[] sanKeySize;
    long[] sanKeySize_ABE;
    long[] sanKeySize_TABS;

    long[] sigSize;
    long[] sanSize;

    String[] signAttr;
    String[] sanAttr;
    String policys;

    List<String> totalMsg;
    List<byte[]> totalMsgByte;
    List<Integer> am;
    List<Integer> dm;
    Integer roundNum = 1;
    //        String[] param = new String[]{"SS512", "SS768"};
    String[] param = new String[]{"SS768"};
    //test the attribute change
    Pairing pairing;

    public byte[] get20byte() {
        byte[] bytes = new byte[20];
        for (int i = 0; i < 20; i++) {
            bytes[i] = (byte) 0x61;
        }
        return bytes;
    }

    public void testAttrChange() {
        Integer maxAttrNum = 10;
        for (int j = 0; j < param.length; j++) {
            createRecord();
            pairing = PairingFactory.getPairing("params/" + param[j] + ".properties");
            for (int i = 0; i < 100; i++) {
                byte[] bytes = get20byte();
                totalMsgByte.add(bytes);
                totalMsg.add(String.valueOf(bytes));
            }
            one_type_attr(20, (0 + 1) * 1, roundNum, 10);
            one_type_attr(20, (0 + 1) * 1, roundNum, 10);
            for (int i = 0; i < maxAttrNum; i++) {
                one_type_attr(i, (i + 1) * 1, roundNum, 10);
                System.out.println("=========================  " + i + " ========================");
            }
            String[] title = new String[maxAttrNum + 1];
            title[0] = "attrNum";
            for (int i = 1; i < title.length; i++) {
                title[i] = String.valueOf(i * 1);
            }
            String fileName = default_path + "computer_TDSC_attr_" + param[j] + ".xls";
            writeResultToExcel(maxAttrNum, roundNum, fileName, "TDSC", title);
        }
    }

    //test the L change
    public void testMsgNumChange() {
        Integer maxMsgNum = 10;
        for (int j = 0; j < param.length; j++) {
            createRecord();
            pairing = PairingFactory.getPairing("params/" + param[j] + ".properties");
            for (int i = 0; i < 1000; i++) {
                byte[] bytes = get20byte();
                totalMsgByte.add(bytes);
                totalMsg.add(String.valueOf(bytes));
            }
            one_type_msgLen(20, 5, roundNum, (0 + 1) * 10);
            for (int i = 0; i < maxMsgNum; i++) {
                one_type_msgLen(i, 5, roundNum, (i + 1) * 10);
                System.out.println("=========================  " + i + " ========================");
            }
            String[] title = new String[maxMsgNum + 1];
            title[0] = "msgNum";
            for (int i = 1; i < title.length; i++) {
                title[i] = String.valueOf(i * 10);
            }
            String fileName = default_path + "computer_TDSC_msgNum_" + param[j] + ".xls";
            writeResultToExcel(maxMsgNum, roundNum, fileName, "TDSC", title);
        }
    }

    public void testSanitizeBlockChange() {
        Integer sanBlock = 10;
        for (int j = 0; j < param.length; j++) {
            createRecord();
            pairing = PairingFactory.getPairing("params/" + param[j] + ".properties");
            for (int i = 0; i < 1000; i++) {
                byte[] bytes = get20byte();
                totalMsgByte.add(bytes);
                totalMsg.add(String.valueOf(bytes));
            }
            for (int i = 0; i < sanBlock; i++) {
                one_sanitize(i, 5, roundNum, 100, i + 1);
                System.out.println("=========================  " + i + " ========================");
            }
            String[] title = new String[sanBlock + 1];
            title[0] = "sanBlock";
            for (int i = 1; i < title.length; i++) {
                title[i] = String.valueOf(i);
            }
            String fileName = default_path + "computer_TDSC_sanBlock_" + param[j] + ".xls";
            writeResultToExcel(sanBlock, roundNum, fileName, "TDSC", title);
        }
    }

    public void one_sanitize(int index, int attrNum, int roundNum, int msgLen, int sanBlock) {
//        PairingParameters typeA1Params = PairParameterUtils.getPairParameterFromString("a_160_512");
        getAttrs(attrNum);
        List<byte[]> msgByte = totalMsgByte.subList(0, msgLen);
        List<String> msg = totalMsg.subList(0, msgLen);
        String message = StringUtils.join(msg, ",");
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
        List<String> msgChg = new ArrayList<>(msg);
        for (int i = 0; i < dmLength; i++) {
            byte[] tmp = msgByteChg.get(i);
            tmp[1] = (byte) 0x63;
            msgByteChg.set(dm.get(i), tmp);
            msgChg.set(dm.get(i), String.valueOf(dm.get(i)));
        }
        String messageChg = StringUtils.join(msgChg, ",");
//        TDSC_MSP tdsc = new TDSC_MSP(pairing, typeA1Params);
        TDSC_MSP_link tdsc = new TDSC_MSP_link(pairing);
        tdsc.setup(pairing, msgLen);
        try {
            long begin = System.currentTimeMillis();
            DWPublicSecretKey dwPublicSecretKey = tdsc.kGenDW(pairing, tdsc.mpk, tdsc.msk, signAttr, "dw1");
            long end = System.currentTimeMillis();
            sigKeyGenTime[index] += 0;//end - begin;
            sigKeySize[index] += 0;//PairingUtils.SerCipherParameter(dwPublicSecretKey).length;
            begin = System.currentTimeMillis();
            AUAttrSecretKey auAttrSecretKey = tdsc.kGenAU(pairing, tdsc.mpk, tdsc.msk, sanAttr, "au1");
            end = System.currentTimeMillis();
            sanKeyGenTime[index] += 0;//end - begin;
            sanKeySize[index] += 0;//PairingUtils.SerCipherParameter(auAttrSecretKey).length;
            begin = System.currentTimeMillis();
            Map<String, Long> detailTime = new HashMap<>();
            TDSCSignature tdscSignature = tdsc.sign(pairing, tdsc.mpk, message, msgByte, policys, dwPublicSecretKey, am, detailTime);
            end = System.currentTimeMillis();
            sigTime[index] += 0;//end - begin;
            sigTime_abe[index] += 0;//detailTime.get("abeTime");
            sigTime_abs[index] += 0;//detailTime.get("absTime");
            sigTime_eqs[index] += 0;//detailTime.get("eqsTime");
            sigTime_bls[index] += 0;//detailTime.get("blsTime");
            sigSize[index] += 0;//PairingUtils.SerCipherParameter(tdscSignature).length;
            for (int k = 0; k < roundNum; k++) {
                begin = System.currentTimeMillis();
                TDSCSignature tdscSignatureChg = tdsc.signChg(pairing, tdsc.mpk, dwPublicSecretKey,
                        messageChg, msgByteChg, policys, tdscSignature, dm, auAttrSecretKey, detailTime);
                end = System.currentTimeMillis();
                sanTime[index] += end - begin;
                sanTime_verify[index] += detailTime.get("verifyTime");
                sanTime_abeDec[index] += detailTime.get("abeDecTime");
                sanTime_abe[index] += detailTime.get("abeChgTime");
                sanTime_abs[index] += detailTime.get("absChgTime");
                sanTime_eqs[index] += detailTime.get("eqsChgTime");
                sanTime_bls[index] += detailTime.get("blsChgTime");

                sanSize[index] += PairingUtils.SerCipherParameter(tdscSignatureChg).length;

                begin = System.currentTimeMillis();
                tdsc.verify(pairing, tdsc.mpk, dwPublicSecretKey, policys,
                        tdscSignatureChg.getMessage(), tdscSignatureChg, detailTime);
                end = System.currentTimeMillis();
                verifyTime[index] += 0;//end - begin;
                verifyTime_abs[index] += 0;//detailTime.get("absVerifyTime");
                verifyTime_eqs[index] += 0;//detailTime.get("eqsVerifyTime");
                verifyTime_bls[index] += 0;//detailTime.get("blsVerifyTime");
            }
        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    public void one_type_attr(int index, int attrNum, int roundNum, int msgLen) {
//        Pairing pairing = PairParameterUtils.getPairingFromString("d_param");//asymmetric
//        PairingParameters typeA1Params = PairParameterUtils.getPairParameterFromString("a_160_512");
        getAttrs(attrNum);
        List<byte[]> msgByte = totalMsgByte.subList(0, msgLen);
        List<String> msg = totalMsg.subList(0, msgLen);
        String message = StringUtils.join(msg, ",");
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
        List<String> msgChg = new ArrayList<>(msg);
        for (int i = 0; i < dmLength; i++) {
            byte[] tmp = msgByteChg.get(i);
            tmp[1] = (byte) 0x63;
            msgByteChg.set(dm.get(i), tmp);
            msgChg.set(dm.get(i), String.valueOf(dm.get(i)));
        }
        String messageChg = StringUtils.join(msgChg, ",");
//        TDSC_MSP tdsc = new TDSC_MSP(pairing, typeA1Params);
        TDSC_MSP_link tdsc = new TDSC_MSP_link(pairing);
        tdsc.setup(pairing, msgLen);
        try {
            for (int k = 0; k < roundNum; k++) {
                long begin = System.currentTimeMillis();
                DWPublicSecretKey dwPublicSecretKey = tdsc.kGenDW(pairing, tdsc.mpk, tdsc.msk, signAttr, "dw1");
                long end = System.currentTimeMillis();
                sigKeyGenTime[index] += end - begin;
                Map<String, Long> detailSize = new HashMap<>();
                tdsc.mpk.getLen(detailSize);
                pubKeySize[index] += detailSize.get("pubKeySize");
                pubKeySize_ABE[index] += detailSize.get("pubKeySize_ABE");
                pubKeySize_TABS[index] += detailSize.get("pubKeySize_TABS");
                dwPublicSecretKey.getLen(detailSize);
                sigKeySize[index] += detailSize.get("sigKeySize");
                sigKeySize_EQS[index] += detailSize.get("sigKeySize_EQS");
                sigKeySize_TABS[index] += detailSize.get("sigKeySize_TABS");
//                pubKeySize[index] += PairingUtils.SerCipherParameter(tdsc.mpk).length;
//                sigKeySize[index] += PairingUtils.SerCipherParameter(dwPublicSecretKey).length;
                begin = System.currentTimeMillis();
                AUAttrSecretKey auAttrSecretKey = tdsc.kGenAU(pairing, tdsc.mpk, tdsc.msk, sanAttr, "au1");
                end = System.currentTimeMillis();
                sanKeyGenTime[index] += end - begin;
                auAttrSecretKey.getLen(detailSize);
//                sanKeySize[index] += PairingUtils.SerCipherParameter(auAttrSecretKey).length;
                sanKeySize[index] += detailSize.get("sanKeySize");
                sanKeySize_ABE[index] += detailSize.get("sanKeySize_ABE");
                sanKeySize_TABS[index] += detailSize.get("sanKeySize_TABS");

                begin = System.currentTimeMillis();
                Map<String, Long> detailTime = new HashMap<>();
                TDSCSignature tdscSignature = tdsc.sign(pairing, tdsc.mpk, message, msgByte, policys, dwPublicSecretKey, am, detailTime);
                end = System.currentTimeMillis();
                sigTime[index] += end - begin;
                sigTime_abe[index] += detailTime.get("abeTime");
                sigTime_abs[index] += detailTime.get("absTime");
                sigTime_eqs[index] += detailTime.get("eqsTime");
                sigTime_bls[index] += detailTime.get("blsTime");

                sigSize[index] += PairingUtils.SerCipherParameter(tdscSignature).length;

                begin = System.currentTimeMillis();
                TDSCSignature tdscSignatureChg = tdsc.signChg(pairing, tdsc.mpk, dwPublicSecretKey,
                        messageChg, msgByteChg, policys, tdscSignature, dm, auAttrSecretKey, detailTime);
                end = System.currentTimeMillis();
//                System.out.println("signChgʱ�䣺" + String.valueOf(end - begin) + "ms");
                sanTime[index] += end - begin;
                sanTime_verify[index] += detailTime.get("verifyTime");
                sanTime_abeDec[index] += detailTime.get("abeDecTime");
                sanTime_abe[index] += detailTime.get("abeChgTime");
                sanTime_abs[index] += detailTime.get("absChgTime");
                sanTime_eqs[index] += detailTime.get("eqsChgTime");
                sanTime_bls[index] += detailTime.get("blsChgTime");

                sanSize[index] += PairingUtils.SerCipherParameter(tdscSignatureChg).length;

                begin = System.currentTimeMillis();
                tdsc.verify(pairing, tdsc.mpk, dwPublicSecretKey, policys,
                        tdscSignatureChg.getMessage(), tdscSignatureChg, detailTime);
                end = System.currentTimeMillis();
//                System.out.println("verifyʱ�䣺" + String.valueOf(end - begin) + "ms");
                verifyTime[index] += end - begin;
                verifyTime_abs[index] += detailTime.get("absVerifyTime");
                verifyTime_eqs[index] += detailTime.get("eqsVerifyTime");
                verifyTime_bls[index] += detailTime.get("blsVerifyTime");
            }
        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    public void one_type_msgLen(int index, int attrNum, int roundNum, int msgLen) {
        getAttrs(attrNum);
        List<byte[]> msgByte = totalMsgByte.subList(0, msgLen);
        List<String> msg = totalMsg.subList(0, msgLen);
        String message = StringUtils.join(msg, ",");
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
        List<String> msgChg = new ArrayList<>(msg);
        for (int i = 0; i < dmLength; i++) {
            byte[] tmp = msgByteChg.get(i);
            tmp[1] = (byte) 0x63;
            msgByteChg.set(dm.get(i), tmp);
            msgChg.set(dm.get(i), String.valueOf(dm.get(i)));
        }
        String messageChg = StringUtils.join(msgChg, ",");
//        TDSC_MSP tdsc = new TDSC_MSP(pairing, typeA1Params);
        TDSC_MSP_link tdsc = new TDSC_MSP_link(pairing);
        tdsc.setup(pairing, msgLen);
        try {
            for (int k = 0; k < roundNum; k++) {
                long begin = System.currentTimeMillis();
                DWPublicSecretKey dwPublicSecretKey = tdsc.kGenDW(pairing, tdsc.mpk, tdsc.msk, signAttr, "dw1");
                long end = System.currentTimeMillis();
                sigKeyGenTime[index] += end - begin;
                Map<String, Long> detailSize = new HashMap<>();
                tdsc.mpk.getLen(detailSize);
                pubKeySize[index] += detailSize.get("pubKeySize");
                pubKeySize_ABE[index] += detailSize.get("pubKeySize_ABE");
                pubKeySize_TABS[index] += detailSize.get("pubKeySize_TABS");
                dwPublicSecretKey.getLen(detailSize);
                sigKeySize[index] += detailSize.get("sigKeySize");
                sigKeySize_EQS[index] += detailSize.get("sigKeySize_EQS");
                sigKeySize_TABS[index] += detailSize.get("sigKeySize_TABS");
//                pubKeySize[index] += PairingUtils.SerCipherParameter(tdsc.mpk).length;
//                sigKeySize[index] += PairingUtils.SerCipherParameter(dwPublicSecretKey).length;
                begin = System.currentTimeMillis();
                AUAttrSecretKey auAttrSecretKey = tdsc.kGenAU(pairing, tdsc.mpk, tdsc.msk, sanAttr, "au1");
                end = System.currentTimeMillis();
                sanKeyGenTime[index] += end - begin;
                auAttrSecretKey.getLen(detailSize);
//                sanKeySize[index] += PairingUtils.SerCipherParameter(auAttrSecretKey).length;
                sanKeySize[index] += detailSize.get("sanKeySize");
                sanKeySize_ABE[index] += detailSize.get("sanKeySize_ABE");
                sanKeySize_TABS[index] += detailSize.get("sanKeySize_TABS");

                begin = System.currentTimeMillis();
                Map<String, Long> detailTime = new HashMap<>();
                TDSCSignature tdscSignature = tdsc.sign(pairing, tdsc.mpk, message, msgByte, policys, dwPublicSecretKey, am, detailTime);
                end = System.currentTimeMillis();
                sigTime[index] += end - begin;
                sigTime_abe[index] += detailTime.get("abeTime");
                sigTime_abs[index] += detailTime.get("absTime");
                sigTime_eqs[index] += detailTime.get("eqsTime");
                sigTime_bls[index] += detailTime.get("blsTime");

                sigSize[index] += PairingUtils.SerCipherParameter(tdscSignature).length;

                begin = System.currentTimeMillis();
                TDSCSignature tdscSignatureChg = tdsc.signChg(pairing, tdsc.mpk, dwPublicSecretKey,
                        messageChg, msgByteChg, policys, tdscSignature, dm, auAttrSecretKey, detailTime);
                end = System.currentTimeMillis();
//                System.out.println("signChgʱ�䣺" + String.valueOf(end - begin) + "ms");
                sanTime[index] += end - begin;
                sanTime_verify[index] += detailTime.get("verifyTime");
                sanTime_abeDec[index] += detailTime.get("abeDecTime");
                sanTime_abe[index] += detailTime.get("abeChgTime");
                sanTime_abs[index] += detailTime.get("absChgTime");
                sanTime_eqs[index] += detailTime.get("eqsChgTime");
                sanTime_bls[index] += detailTime.get("blsChgTime");

                sanSize[index] += PairingUtils.SerCipherParameter(tdscSignatureChg).length;
                begin = System.currentTimeMillis();
                tdsc.verify(pairing, tdsc.mpk, dwPublicSecretKey, policys,
                        tdscSignatureChg.getMessage(), tdscSignatureChg, detailTime);
                end = System.currentTimeMillis();
//                System.out.println("verifyʱ�䣺" + String.valueOf(end - begin) + "ms");
                verifyTime[index] += end - begin;
                verifyTime_abs[index] += detailTime.get("absVerifyTime");
                verifyTime_eqs[index] += detailTime.get("eqsVerifyTime");
                verifyTime_bls[index] += detailTime.get("blsVerifyTime");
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
        datatmp.put("sigTime_abs ", sigTime_abs);
        datatmp.put("sigTime_abe  ", sigTime_abe);
        datatmp.put("sigTime_eqs ", sigTime_eqs);
        datatmp.put("sigTime_bls ", sigTime_bls);
        datatmp.put("sanTime ", sanTime);
        datatmp.put("sanTime_verify ", sanTime_verify);
        datatmp.put("sanTime_abs  ", sanTime_abs);
        datatmp.put("sanTime_abeDec  ", sanTime_abeDec);
        datatmp.put("sanTime_abe  ", sanTime_abe);
        datatmp.put("sanTime_eqs ", sanTime_eqs);
        datatmp.put("sanTime_bls ", sanTime_bls);
        datatmp.put("verifyTime ", verifyTime);
        datatmp.put("verifyTime_abs  ", verifyTime_abs);
        datatmp.put("verifyTime_eqs ", verifyTime_eqs);
        datatmp.put("verifyTime_bls ", verifyTime_bls);
        datatmp.put("sigKeySize ", sigKeySize);
        datatmp.put("sigKeySize_EQS ", sigKeySize_EQS);
        datatmp.put("sigKeySize_TABS ", sigKeySize_TABS);
        datatmp.put("sanKeySize ", sanKeySize);
        datatmp.put("sanKeySize_ABE ", sanKeySize_ABE);
        datatmp.put("sanKeySize_TABS ", sanKeySize_TABS);

        datatmp.put("pubKeySize ", pubKeySize);
        datatmp.put("pubKeySize_ABE ", pubKeySize_ABE);
        datatmp.put("pubKeySize_TABS ", pubKeySize_TABS);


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
        sigKeySize_EQS = new long[SIZE];
        sigKeySize_TABS = new long[SIZE];
        sanKeySize = new long[SIZE];
        sanKeySize_ABE = new long[SIZE];
        sanKeySize_TABS = new long[SIZE];
        sigSize = new long[SIZE];
        sanSize = new long[SIZE];
        pubKeySize = new long[SIZE];
        pubKeySize_ABE = new long[SIZE];
        pubKeySize_TABS = new long[SIZE];

        String[] signAttr;
        String[] sanAttr;
        String policys;

        totalMsg = new ArrayList<>();
        totalMsgByte = new ArrayList<byte[]>();
    }

    public void getAttrs(Integer num) {
        String[] signAttrTmp = new String[num];
        String[] sanAttrsTmp = new String[num];
        String policy = "";
        for (int i = 0; i < num - 1; i++) {
            sanAttrsTmp[i] = String.valueOf(200 + i);
            signAttrTmp[i] = String.valueOf(200 + i);
            policy += sanAttrsTmp[i] + " and ";
        }
        sanAttrsTmp[num - 1] = String.valueOf(200 + num - 1);
        policy += String.valueOf(200 + num - 1);
        signAttrTmp[num - 1] = String.valueOf(200 + num - 1);

        signAttr = signAttrTmp;
        sanAttr = sanAttrsTmp;
        policys = policy;
    }


}

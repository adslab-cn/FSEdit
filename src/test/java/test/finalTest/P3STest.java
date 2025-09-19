package test.finalTest;

import basic.ExcelUtil;
import basic.FileUtils;
import basic.PairingUtils;
import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Pairing;
import it.unisa.dia.gas.plaf.jpbc.pairing.PairingFactory;
import junit.framework.TestCase;
import p3s.P3S;
import p3s.Params;
import p3s.parameters.KeyPair_P3S;
import p3s.parameters.KeyPair_P3S_Sig;
import p3s.parameters.SecretKey_S_P3S;
import p3s.parameters.Signature_P3S;

import java.util.*;

public class P3STest extends TestCase {
    private static final String default_path = "benchmarks/mytest/P3S/";
    String CHARSET_NAME = "UTF-8";
    Integer SIZE = 30;
    //time
    long[] sigKeyGenTime;
    long[] sanKeyGenTime;
    long[] sigTime;
    long[] sigTime_pch;
    long[] sigTime_sps;
    long[] sigTime_cs;
    long[] sigTime_nizk;

    long[] sanTime;
    long[] sanTime_verify;
    long[] sanTime_pch;
    long[] sanTime_cs;
    long[] sanTime_nizk;

    long[] verifyTime;
    long[] verifyTime_pch;
    long[] verifyTime_sps;
    long[] verifyTime_nizk;
    //size
    long[] sigKeySize;
    long[] sanKeySize;
    long[] sigSize;
    long[] sanSize;
    long[] pubKeySize;

    String[] sanAttr;
    String policys;

    ArrayList<String> totalMsg;
    List<byte[]> totalMsgByte;
    List<Integer> am;
    ArrayList<Integer> dm;

    Integer roundNum = 1;
    String[] param = new String[]{"MNT159", "MNT224"};

    public byte[] get20byte() {
        byte[] bytes = new byte[20];
        for (int i = 0; i < 20; i++) {
            bytes[i] = (byte) 0x61;
        }
        return bytes;
    }

    Params params;

    //test the attribute change
    public void testAttrChange() {
        Integer maxAttrNum = 10;
        for (int j = 0; j < param.length; j++) {
            createRecord();
            params = new Params("params/" + param[j] + ".properties");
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
            String fileName = default_path + "computer_P3S_attr_" + param[j] + ".xls";
            writeResultToExcel(maxAttrNum, roundNum, fileName, "P3S", title);
        }
    }

    //test the L change
    public void testMsgNumChange() {
        Integer maxMsgNum = 10;
        for (int j = 0; j < param.length; j++) {
            createRecord();
            params = new Params("params/" + param[j] + ".properties");
            for (int i = 0; i < 1000; i++) {
                byte[] bytes = get20byte();
                totalMsgByte.add(bytes);
                totalMsg.add(String.valueOf(bytes));
            }
            one_type_msgLen(20, 5, roundNum, (0+ 1) * 10);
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
            String fileName = default_path + "computer_P3S_msgNum_" + param[j] + ".xls";
            writeResultToExcel(maxMsgNum, roundNum, fileName, "P3S", title);
        }
    }

    public void testSanitizeBlockChange() {
        Integer sanBlock = 10;
        for (int j = 0; j < param.length; j++) {
            createRecord();
            params = new Params("params/" + param[j] + ".properties");
            for (int i = 0; i < 100; i++) {
                byte[] bytes = get20byte();
                totalMsgByte.add(bytes);
                totalMsg.add(String.valueOf(bytes));
            }
            for (int i = 0; i < sanBlock; i++) {
                one_sanitize(i, 5, roundNum, 100, i + 1);
                System.out.println("=========================  " + i + " ========================");
            }
            String[] title = new String[sanBlock + 1];
            title[0] = "attrNum";
            for (int i = 1; i < title.length; i++) {
                title[i] = String.valueOf(i);
            }
            String fileName = default_path + "computer_P3S_sanBlock_" + param[j] + ".xls";
            writeResultToExcel(sanBlock, roundNum, fileName, "P3S", title);
        }
    }

    public void one_type_attr(int index, int attrNum, int roundNum, int msgLen) {
//        Params params = new Params("params/MNT224.properties");
        getAttrs(attrNum);
        List<byte[]> msgList = totalMsgByte.subList(0, msgLen);
        byte[] msg = mergeMultipleArrays(msgList);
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
        List<byte[]> msgListChg = new ArrayList<>();
        msgListChg.addAll(msgList);
        for (int i = 0; i < dmLength; i++) {
            byte[] tmp = msgListChg.get(i);
            tmp[1] = (byte) 0x63;
            msgListChg.set(dm.get(i), tmp);
        }
        byte[] msgChg = mergeMultipleArrays(msgListChg);

        P3S p3s = new P3S(params);
        p3s.parGen();
        KeyPair_P3S keyPair_p3S = p3s.setup();
        pubKeySize[index] = keyPair_p3S.getPk_p3s().getLen()*roundNum;
        try {
            for (int k = 0; k < roundNum; k++) {
                long begin = System.currentTimeMillis();
                KeyPair_P3S_Sig signerKeyPair = p3s.keyGenSig();
                long end = System.currentTimeMillis();
                sigKeyGenTime[index] += end - begin;

                sigKeySize[index] += PairingUtils.SerCipherParameter(signerKeyPair.getSk_p3s_sig()).length;
                begin = System.currentTimeMillis();
                Element[] sanitizerkeyPair = p3s.keyGenSan();
                SecretKey_S_P3S sanAttrKey = p3s.addSan(keyPair_p3S.getPk_p3s(), keyPair_p3S.getSk_p3s(), sanitizerkeyPair[1], sanAttr);
                end = System.currentTimeMillis();
                sanKeyGenTime[index] += end - begin;
                sanKeySize[index] += PairingUtils.SerCipherParameter(sanAttrKey).length + sanitizerkeyPair[0].toBytes().length;
                begin = System.currentTimeMillis();
                Map<String, Long> detailTime = new HashMap<>();
                Signature_P3S signature = p3s.sign(keyPair_p3S.getPk_p3s(), signerKeyPair, msgList, msg, am, policys, detailTime);
                end = System.currentTimeMillis();
                sigTime[index] += end - begin;
                sigTime_pch[index] += detailTime.get("pchTime");
                sigTime_sps[index] += detailTime.get("spsTime");
                sigTime_cs[index] += detailTime.get("csTime");
                sigTime_nizk[index] += detailTime.get("nizkTime");

                sigSize[index] += PairingUtils.SerCipherParameter(signature).length;

                begin = System.currentTimeMillis();
                Signature_P3S signatureChg = p3s.sanitize(keyPair_p3S.getPk_p3s(), signerKeyPair.getPk_p3S_sig(), sanitizerkeyPair, sanAttrKey
                        , signature.getMsgList(), signature.getMsg(), signature, msgListChg, msgChg, detailTime);
                end = System.currentTimeMillis();
                sanTime[index] += end - begin;
                sanTime_verify[index] += detailTime.get("spsChgVerifyTime");
                sanTime_pch[index] += detailTime.get("pchChgTime");
                sanTime_cs[index] += detailTime.get("csChgTime");
                sanTime_nizk[index] += detailTime.get("nizkChgTime");
                sanSize[index] += PairingUtils.SerCipherParameter(signatureChg).length;
                begin = System.currentTimeMillis();
                boolean resChg = p3s.verify(keyPair_p3S.getPk_p3s(), signerKeyPair.getPk_p3S_sig(), signatureChg, signatureChg.getMsgList(), signatureChg.getMsg(), detailTime);
                end = System.currentTimeMillis();
//                System.out.println("verifyʱ�䣺" + String.valueOf(end - begin) + "ms");
                verifyTime[index] += end - begin;
                verifyTime_pch[index] += detailTime.get("pchVerifyTime");
                verifyTime_sps[index] += detailTime.get("spsVerifyTime");
                verifyTime_nizk[index] += detailTime.get("nizkVerifyTime");
            }
        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    public void one_type_msgLen(int index, int attrNum, int roundNum, int msgLen) {
        getAttrs(attrNum);
        List<byte[]> msgList = totalMsgByte.subList(0, msgLen);
        byte[] msg = mergeMultipleArrays(msgList);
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
        List<byte[]> msgListChg = new ArrayList<>();
        msgListChg.addAll(msgList);
        for (int i = 0; i < dmLength; i++) {
            byte[] tmp = msgListChg.get(i);
            tmp[1] = (byte) 0x63;
            msgListChg.set(dm.get(i), tmp);
        }
        byte[] msgChg = mergeMultipleArrays(msgListChg);

        P3S p3s = new P3S(params);
        p3s.parGen();
        KeyPair_P3S keyPair_p3S = p3s.setup();
        try {
            long begin = System.currentTimeMillis();
            KeyPair_P3S_Sig signerKeyPair = p3s.keyGenSig();
            long end = System.currentTimeMillis();
            sigKeyGenTime[index] +=0;// end - begin;
            sigKeySize[index] = PairingUtils.SerCipherParameter(signerKeyPair.getSk_p3s_sig()).length*roundNum;
            begin = System.currentTimeMillis();
            Element[] sanitizerkeyPair = p3s.keyGenSan();
            SecretKey_S_P3S sanAttrKey = p3s.addSan(keyPair_p3S.getPk_p3s(), keyPair_p3S.getSk_p3s(), sanitizerkeyPair[1], sanAttr);
            end = System.currentTimeMillis();
            sanKeyGenTime[index] += 0;//end - begin;
            sanKeySize[index] = PairingUtils.SerCipherParameter(sanAttrKey).length*roundNum;
            pubKeySize[index] = keyPair_p3S.getPk_p3s().getLen()*roundNum;// + sanitizerkeyPair[0].toBytes().length;
            for (int k = 0; k < roundNum; k++) {
                begin = System.currentTimeMillis();
                Map<String, Long> detailTime = new HashMap<>();
                Signature_P3S signature = p3s.sign(keyPair_p3S.getPk_p3s(), signerKeyPair, msgList, msg, am, policys, detailTime);
                end = System.currentTimeMillis();
                sigTime[index] += end - begin;
                sigTime_pch[index] += detailTime.get("pchTime");
                sigTime_sps[index] += detailTime.get("spsTime");
                sigTime_cs[index] += detailTime.get("csTime");
                sigTime_nizk[index] += detailTime.get("nizkTime");
                sigSize[index] += PairingUtils.SerCipherParameter(signature).length;
                begin = System.currentTimeMillis();
                Signature_P3S signatureChg = p3s.sanitize(keyPair_p3S.getPk_p3s(), signerKeyPair.getPk_p3S_sig(), sanitizerkeyPair, sanAttrKey
                        , signature.getMsgList(), signature.getMsg(), signature, msgListChg, msgChg, detailTime);
                end = System.currentTimeMillis();
                sanTime[index] += end - begin;
                sanTime_verify[index] += detailTime.get("spsChgVerifyTime");
                sanTime_pch[index] += detailTime.get("pchChgTime");
                sanTime_cs[index] += detailTime.get("csChgTime");
                sanTime_nizk[index] += detailTime.get("nizkChgTime");
                sanSize[index] += PairingUtils.SerCipherParameter(signatureChg).length;
                begin = System.currentTimeMillis();
                boolean resChg = p3s.verify(keyPair_p3S.getPk_p3s(), signerKeyPair.getPk_p3S_sig(), signatureChg, signatureChg.getMsgList(), signatureChg.getMsg(), detailTime);
                end = System.currentTimeMillis();
//                System.out.println("verifyʱ�䣺" + String.valueOf(end - begin) + "ms");
                verifyTime[index] += end - begin;
                verifyTime_pch[index] += detailTime.get("pchVerifyTime");
                verifyTime_sps[index] += detailTime.get("spsVerifyTime");
                verifyTime_nizk[index] += detailTime.get("nizkVerifyTime");
            }
        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    public void one_sanitize(int index, int attrNum, int roundNum, int msgLen, int sanBlock) {
        getAttrs(attrNum);
        List<byte[]> msgList = totalMsgByte.subList(0, msgLen);
        byte[] msg = mergeMultipleArrays(msgList);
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
        List<byte[]> msgListChg = new ArrayList<>();
        msgListChg.addAll(msgList);
        for (int i = 0; i < dmLength; i++) {
            byte[] tmp = msgListChg.get(i);
            tmp[1] = (byte) 0x63;
            msgListChg.set(dm.get(i), tmp);
        }
        byte[] msgChg = mergeMultipleArrays(msgListChg);
        P3S p3s = new P3S(params);
        p3s.parGen();
        KeyPair_P3S keyPair_p3S = p3s.setup();
        try {
            long begin = System.currentTimeMillis();
            KeyPair_P3S_Sig signerKeyPair = p3s.keyGenSig();
            long end = System.currentTimeMillis();
            sigKeyGenTime[index] += 0;//end - begin;
            sigKeySize[index] += 0;//PairingUtils.SerCipherParameter(signerKeyPair.getSk_p3s_sig()).length;
            begin = System.currentTimeMillis();
            Element[] sanitizerkeyPair = p3s.keyGenSan();
            SecretKey_S_P3S sanAttrKey = p3s.addSan(keyPair_p3S.getPk_p3s(), keyPair_p3S.getSk_p3s(), sanitizerkeyPair[1], sanAttr);
            end = System.currentTimeMillis();
            sanKeyGenTime[index] += 0;// end - begin;
            sanKeySize[index] += 0;//PairingUtils.SerCipherParameter(sanAttrKey).length + sanitizerkeyPair[0].toBytes().length;
            begin = System.currentTimeMillis();
            Map<String, Long> detailTime = new HashMap<>();
            Signature_P3S signature = p3s.sign(keyPair_p3S.getPk_p3s(), signerKeyPair, msgList, msg, am, policys, detailTime);
            end = System.currentTimeMillis();
            sigTime[index] += 0;//end - begin;
            sigTime_pch[index] += 0;//detailTime.get("pchTime");
            sigTime_sps[index] += 0;// detailTime.get("spsTime");
            sigTime_cs[index] += 0;//detailTime.get("csTime");
            sigTime_nizk[index] += 0;// detailTime.get("nizkTime");
            sigSize[index] += 0;//PairingUtils.SerCipherParameter(signature).length;
            for (int k = 0; k < roundNum; k++) {
                begin = System.currentTimeMillis();
                Signature_P3S signatureChg = p3s.sanitize(keyPair_p3S.getPk_p3s(), signerKeyPair.getPk_p3S_sig(), sanitizerkeyPair, sanAttrKey
                        , signature.getMsgList(), signature.getMsg(), signature, msgListChg, msgChg, detailTime);
                end = System.currentTimeMillis();
                sanTime[index] += end - begin;
                sanTime_verify[index] += detailTime.get("spsChgVerifyTime");
                sanTime_pch[index] += detailTime.get("pchChgTime");
                sanTime_cs[index] += detailTime.get("csChgTime");
                sanTime_nizk[index] += detailTime.get("nizkChgTime");
                sanSize[index] += PairingUtils.SerCipherParameter(signatureChg).length;
                begin = System.currentTimeMillis();
                boolean resChg = p3s.verify(keyPair_p3S.getPk_p3s(), signerKeyPair.getPk_p3S_sig(), signatureChg, signatureChg.getMsgList(), signatureChg.getMsg(), detailTime);
                end = System.currentTimeMillis();
                verifyTime[index] += end - begin;
                verifyTime_pch[index] += detailTime.get("pchVerifyTime");
                verifyTime_sps[index] += detailTime.get("spsVerifyTime");
                verifyTime_nizk[index] += detailTime.get("nizkVerifyTime");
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
        datatmp.put("sigTime_pch ", sigTime_pch);
        datatmp.put("sigTime_sps  ", sigTime_sps);
        datatmp.put("sigTime_cs ", sigTime_cs);
        datatmp.put("sigTime_nizk ", sigTime_nizk);
        datatmp.put("sanTime ", sanTime);
        datatmp.put("sanTime_verify ", sanTime_verify);
        datatmp.put("sanTime_pch  ", sanTime_pch);
        datatmp.put("sanTime_cs  ", sanTime_cs);
        datatmp.put("sanTime_nizk ", sanTime_nizk);
        datatmp.put("verifyTime ", verifyTime);
        datatmp.put("verifyTime_pch  ", verifyTime_pch);
        datatmp.put("verifyTime_sps ", verifyTime_sps);
        datatmp.put("verifyTime_nizk ", verifyTime_nizk);
        datatmp.put("sigKeySize ", sigKeySize);
        datatmp.put("sanKeySize ", sanKeySize);
        datatmp.put("sigSize", sigSize);
        datatmp.put("sanSize ", sanSize);
        datatmp.put("pubKeySize ", pubKeySize);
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
        String policy = "";
        String[] sanAttrTmp = new String[num];
        for (int i = 0; i < num - 1; i++) {
            sanAttrTmp[i] = String.valueOf(200 + i);
            policy += sanAttrTmp[i] + " and ";
        }
        sanAttrTmp[num - 1] = String.valueOf(200 + num - 1);
        policy += sanAttrTmp[num - 1];
        sanAttr = sanAttrTmp;
        policys = policy;
    }

    public byte[] mergeMultipleArrays(List<byte[]> arrays) {
        int length = 0;
        for (int i = 0; i < arrays.size(); i++) {
            length += arrays.get(i).length;
        }
        int interimLength = 0;
        byte[] result = new byte[length];
        for (int i = 0; i < arrays.size(); i++) {
            System.arraycopy(arrays.get(i), 0, result, interimLength, arrays.get(i).length);
            interimLength += arrays.get(i).length;
        }
        return result;
    }


    public void createRecord() {
        sigKeyGenTime = new long[SIZE];
        sanKeyGenTime = new long[SIZE];
        sigTime = new long[SIZE];
        sigTime_pch = new long[SIZE];
        sigTime_sps = new long[SIZE];
        sigTime_cs = new long[SIZE];
        sigTime_nizk = new long[SIZE];

        sanTime = new long[SIZE];
        sanTime_verify = new long[SIZE];
        sanTime_pch = new long[SIZE];
        sanTime_cs = new long[SIZE];
        sanTime_nizk = new long[SIZE];

        verifyTime = new long[SIZE];
        verifyTime_pch = new long[SIZE];
        verifyTime_sps = new long[SIZE];
        verifyTime_nizk = new long[SIZE];
        //size
        sigKeySize = new long[SIZE];
        sanKeySize = new long[SIZE];
        sigSize = new long[SIZE];
        sanSize = new long[SIZE];
        pubKeySize = new long[SIZE];

        totalMsg = new ArrayList<>();
        totalMsgByte = new ArrayList<byte[]>();
    }

}

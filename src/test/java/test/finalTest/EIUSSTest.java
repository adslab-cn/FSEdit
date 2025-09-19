package test.finalTest;

import basic.ExcelUtil;
import basic.SerializeUtils;
import iuss.IUSS.*;
import it.unisa.dia.gas.jpbc.Pairing;
import it.unisa.dia.gas.plaf.jpbc.pairing.PairingFactory;
import junit.framework.TestCase;

import java.util.*;

public class EIUSSTest extends TestCase {
    private static final String default_path = "benchmarks/mytest/EIUSS/";
    String CHARSET_NAME = "UTF-8";
    Integer SIZE = 30;
    //time
    long[] sigKeyGenTime;
    long[] sanKeyGenTime;
    long[] sigTime;
    long[] sanTime;
    long[] verifyTime;
    //size
    long[] sigKeySize;
    long[] sigKeySize_EQS;
    long[] sigKeySize_VRS;
    long[] sanKeySize;
    long[] sanKeySize_PKE;
    long[] sanKeySize_VRS;
    long[] sigSize;
    long[] sanSize;
    long[] pubKeySize;

    List<String> totalMsg;
    List<byte[]> totalMsgByte;

    EIUSS eiuss;
//    String[] param = new String[]{"MNT159", "MNT224"};
    String[] param = new String[]{"MNT224"};
    Pairing pairing;
    int roundNum = 1;

    public byte[] get20byte() {
        byte[] bytes = new byte[20];
        for (int i = 0; i < 20; i++) {
            bytes[i] = (byte) 0x61;
        }
        return bytes;
    }

    public void testMsgChange() {
        Integer maxMsgNum = 10;
        for (int j = 0; j < param.length; j++) {
            createRecord();
            pairing = PairingFactory.getPairing("params/" + param[j] + ".properties");
            for (int i = 0; i < 100; i++) {
                byte[] bytes = get20byte();
                totalMsgByte.add(bytes);
                totalMsg.add(String.valueOf(bytes));
            }
            one_type_msgLen(20, roundNum, (0 + 1) * 10);
            one_type_msgLen(20, roundNum, (0 + 1) * 10);
            for (int i = 0; i < maxMsgNum; i++) {
                one_type_msgLen(i, roundNum, (i + 1) * 10);
                System.out.println("=========================  " + i + " ========================");
            }
            String[] title = new String[maxMsgNum + 1];
            title[0] = "msgNum";
            for (int i = 1; i < title.length; i++) {
                title[i] = String.valueOf(i * 10);
            }
            String fileName = default_path + "computer_EIUSS_msgNum_" + param[j] + ".xls";
            writeResultToExcel(maxMsgNum, roundNum, fileName, "EIUSS", title);
        }
    }

    private void one_type_msgLen(int index, Integer roundNum, Integer L) {
        //原始消息
        List<byte[]> msgByte = totalMsgByte.subList(0, L);
        List<String> msg = totalMsg.subList(0, L);
//        String message = StringUtils.join(msg, ",");
        List<byte[]> msgList = totalMsgByte.subList(0, L);
        int amLength = L / 10;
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

        eiuss = new EIUSS(pairing);
        EIUSSSignerKey eiussSignerKey = eiuss.kGens(pairing, L);
        EIUSSSanitizerKey eiussSanitizerKey = eiuss.kGenz(pairing);
        EIUSSPublicParam pp = eiuss.pp;
        Map<String, Long> detailSize = new HashMap<>();
        eiussSanitizerKey.getLen(detailSize);
        eiussSignerKey.getLen(detailSize);

        sanKeySize[index] = detailSize.get("sanKeySize") * roundNum;
        sanKeySize_PKE[index] = detailSize.get("sanKeySize_PKE") * roundNum;
        sanKeySize_VRS[index] = detailSize.get("sanKeySize_VRS") * roundNum;
        sigKeySize[index] = detailSize.get("sigKeySize") * roundNum;
        sigKeySize_EQS[index] = detailSize.get("sigKeySize_EQS") * roundNum;
        sigKeySize_VRS[index] = detailSize.get("sigKeySize_VRS") * roundNum;
        pubKeySize[index] = pp.getLen() * roundNum;
//        try {
//            for (int k = 0; k < roundNum; k++) {
//                long begin = System.currentTimeMillis();
//                Map<String, Long> detailTime = new HashMap<>();
//                EIUSSSignature1 eiussSignature1 = eiuss.sign(pairing, pp, eiussSignerKey, eiussSanitizerKey, msgByte, am, detailTime);
//                long end = System.currentTimeMillis();
////            System.out.println("签名时间：" + String.valueOf(end - begin) + "ms");
//                sigTime[index] += end - begin;
//                sigSize[index] += SerializeUtils.serializeToByte(eiussSignature1).length;
//
//                begin = System.currentTimeMillis();
//                EIUSSSignature1 eiussSignatureSan1 = eiuss.san(pairing, pp, eiussSignerKey, eiussSanitizerKey, eiussSignature1, msgListChg, dm, detailTime);
//                end = System.currentTimeMillis();
////            System.out.println("净化时间：" + String.valueOf(end - begin) + "ms");
//                sanTime[index] += end - begin;
//
//                begin = System.currentTimeMillis();
//                Boolean re3 = eiuss.verify(pairing, pp, eiussSignerKey, eiussSanitizerKey, eiussSignatureSan1, msgListChg, detailTime);
//                end = System.currentTimeMillis();
////            System.out.println("验证时间：" + String.valueOf(end - begin) + "ms");
//                verifyTime[index] += end - begin;
//            }
//        } catch (Exception e) {
//            e.printStackTrace();
//        }
    }

    //mod 1%-10%
    public void testSanitizeBlockChange() {
        Integer sanBlock = 10;
        for (int j = 0; j < param.length; j++) {
            createRecord();
            pairing = PairingFactory.getPairing("params/" + param[j] + ".properties");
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
            title[0] = "sanBlock";
            for (int i = 1; i < title.length; i++) {
                title[i] = String.valueOf(i);
            }
            String fileName = default_path + "computer_FSEdit_sanBlock_" + param[j] + ".xls";
            writeResultToExcel(sanBlock, roundNum, fileName, "fsedit", title);
        }
    }

    public void one_sanitize(int index, int attrNum, int roundNum, int L, int sanBlock) {
        //原始消息
        List<byte[]> msgByte = totalMsgByte.subList(0, L);
        List<String> msg = totalMsg.subList(0, L);
//        String message = StringUtils.join(msg, ",");
        List<byte[]> msgList = totalMsgByte.subList(0, L);
        int amLength = L / 10;
        List<Integer> am = new ArrayList<>();
        for (int i = 0; i < amLength; i++) {
            am.add(i);
        }
        int dmLength = (L / 10) * sanBlock;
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

        eiuss = new EIUSS(pairing);
        EIUSSSignerKey eiussSignerKey = eiuss.kGens(pairing, L);
        EIUSSSanitizerKey eiussSanitizerKey = eiuss.kGenz(pairing);
        EIUSSPublicParam pp = eiuss.pp;
        Map<String, Long> detailSize = new HashMap<>();
        eiussSanitizerKey.getLen(detailSize);
        eiussSignerKey.getLen(detailSize);

        sanKeySize[index] = detailSize.get("sanKeySize") * roundNum;
        sanKeySize_PKE[index] = detailSize.get("sanKeySize_PKE") * roundNum;
        sanKeySize_VRS[index] = detailSize.get("sanKeySize_VRS") * roundNum;
        sigKeySize[index] = detailSize.get("sigKeySize") * roundNum;
        sigKeySize_EQS[index] = detailSize.get("sigKeySize_EQS") * roundNum;
        sigKeySize_VRS[index] = detailSize.get("sigKeySize_VRS") * roundNum;
        pubKeySize[index] = pp.getLen() * roundNum;
        try {
            for (int k = 0; k < roundNum; k++) {
                long begin = System.currentTimeMillis();
                Map<String, Long> detailTime = new HashMap<>();
                EIUSSSignature1 eiussSignature1 = eiuss.sign(pairing, pp, eiussSignerKey, eiussSanitizerKey, msgByte, am, detailTime);
                long end = System.currentTimeMillis();
//            System.out.println("签名时间：" + String.valueOf(end - begin) + "ms");
                sigTime[index] += end - begin;
                sigSize[index] += SerializeUtils.serializeToByte(eiussSignature1).length;

                begin = System.currentTimeMillis();
                EIUSSSignature1 eiussSignatureSan1 = eiuss.san(pairing, pp, eiussSignerKey, eiussSanitizerKey, eiussSignature1, msgListChg, dm, detailTime);
                end = System.currentTimeMillis();
//            System.out.println("净化时间：" + String.valueOf(end - begin) + "ms");
                sanTime[index] += end - begin;

                begin = System.currentTimeMillis();
                Boolean re3 = eiuss.verify(pairing, pp, eiussSignerKey, eiussSanitizerKey, eiussSignatureSan1, msgListChg, detailTime);
                end = System.currentTimeMillis();
//            System.out.println("验证时间：" + String.valueOf(end - begin) + "ms");
                verifyTime[index] += end - begin;
            }
        } catch (Exception e) {
            e.printStackTrace();
        }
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

    public void writeResultToExcel(int num, int roundNum, String fileName, String sheetName, String[] title) {
        Map<String, long[]> datatmp = new HashMap<>();
        datatmp.put("sigKeyGenTime ", sigKeyGenTime);
        datatmp.put("sanKeyGenTime", sanKeyGenTime);
        datatmp.put("sigTime", sigTime);
        datatmp.put("sanTime ", sanTime);
        datatmp.put("verifyTime ", verifyTime);
        datatmp.put("sigKeySize ", sigKeySize);
        datatmp.put("sigKeySize_EQS ", sigKeySize_EQS);
        datatmp.put("sigKeySize_VRS ", sigKeySize_VRS);
        datatmp.put("sanKeySize ", sanKeySize);
        datatmp.put("sanKeySize_PKE ", sanKeySize_PKE);
        datatmp.put("sanKeySize_VRS ", sanKeySize_VRS);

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


    public void createRecord() {
        sigKeyGenTime = new long[SIZE];
        sanKeyGenTime = new long[SIZE];
        sigTime = new long[SIZE];
        sanTime = new long[SIZE];
        verifyTime = new long[SIZE];
        //size
        sigKeySize = new long[SIZE];
        sigKeySize_EQS = new long[SIZE];
        sigKeySize_VRS = new long[SIZE];
        sanKeySize_PKE = new long[SIZE];
        sanKeySize_VRS = new long[SIZE];
        sanKeySize = new long[SIZE];
        sigSize = new long[SIZE];
        sanSize = new long[SIZE];
        pubKeySize = new long[SIZE];

        totalMsg = new ArrayList<>();
        totalMsgByte = new ArrayList<byte[]>();
    }

}

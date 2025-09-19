package test.finalTest;

import absc.ABSC;
import absc.ABSCAttrSecretkey;
import absc.ABSCCiphertext;
import absc.ABSCPublicParam;
import basic.ExcelUtil;
import basic.FileUtils;
import basic.PairingUtils;
import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Pairing;
import it.unisa.dia.gas.plaf.jpbc.pairing.PairingFactory;
import junit.framework.TestCase;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

public class ABSCTest extends TestCase {
    private static final String default_path = "benchmarks/mytest/ABSC/";
    Integer SIZE = 30;
    //time
    long[] signKeyGenTime;
    long[] encryptKeyGenTime;
    long[] signcryptionTime;
    long[] encryptTime;
    long[] signTime;
    long[] designcryptionTime;
    long[] verifyTime;
    long[] decryptTime;
    long[] signKeySize;
    long[] encryptKeySize;
    long[] cipherTextSize;

    String[] Uattr;
    String[] Dattr;
    String[] Sattr;
    String signPolicy;
    String encryptPolicy;
    byte[] bytesMsg;
    Integer roundNum = 10;
    String[] param = new String[]{"SS512", "SS768"};
    Pairing pairing;

    public byte[] get20byte(int length) {
        byte[] bytes = new byte[length];
        for (int i = 0; i < length; i++) {
            bytes[i] = (byte) 0x61;
        }
        return bytes;
    }

    public void testAttrChange() {
        bytesMsg = get20byte(20 * 100);
        Integer maxAttrNum = 10;
        for (int j = 0; j < param.length; j++) {
            createRecord();
            pairing = PairingFactory.getPairing("params/" + param[j] + ".properties");
            bytesMsg = get20byte(20 * 100);
            for (int i = 0; i < maxAttrNum; i++) {
                one_type_attr(i, (i + 1) * 1, roundNum, 100);
                System.out.println("=========================  " + i + " ========================");
            }
            String[] title = new String[maxAttrNum + 1];
            title[0] = "attrNum";
            for (int i = 1; i < title.length; i++) {
                title[i] = String.valueOf(i * 1);
            }
            String fileName = default_path + "computer_ABSC_attr_" + param[j] + ".xls";
            writeResultToExcel(maxAttrNum, roundNum, fileName, "ABSC", title);
        }
    }

    public void testMsgNumChange() {
        Integer maxMsgNum = 10;
        for (int j = 0; j < param.length; j++) {
            createRecord();
            pairing = PairingFactory.getPairing("params/" + param[j] + ".properties");
            for (int i = 0; i < maxMsgNum; i++) {
                bytesMsg = get20byte(20 * (i + 1) * 100);
                one_type_attr(i, 5, roundNum, (i + 1) * 100);
                System.out.println("=========================  " + i + " ========================");
            }
            String[] title = new String[maxMsgNum + 1];
            title[0] = "msgNum";
            for (int i = 1; i < title.length; i++) {
                title[i] = String.valueOf(i * 100);
            }
            String fileName = default_path + "computer_ABSC_msgNum_" + param[j] + ".xls";
            writeResultToExcel(maxMsgNum, roundNum, fileName, "ABSC", title);
        }
    }

    public void one_type_attr(int index, int attrNum, int roundNum, int msgLen) {
//        String pairingParameterPath = "params/MNT224.properties";//SS512
//        Pairing pairing = PairingFactory.getPairing(pairingParameterPath);
        getAttrs(attrNum);
        ABSC absc = new ABSC();
        ABSCPublicParam abscPublicParam = absc.setUp(pairing, Uattr, 160);
        Element msk = absc.msk.getImmutable();
        try {
            for (int k = 0; k < roundNum; k++) {
                long begin = System.currentTimeMillis();
                ABSCAttrSecretkey encryptKey = absc.dExtract(abscPublicParam, msk, Dattr);
                long end = System.currentTimeMillis();
                encryptKeyGenTime[index] += (end - begin);
                encryptKeySize[index] += PairingUtils.SerCipherParameter(encryptKey).length;
//                System.out.println("dExtract time:  " + (end - begin));
                begin = System.currentTimeMillis();
                ABSCAttrSecretkey signKey = absc.sExtract(abscPublicParam, msk, Sattr);
                end = System.currentTimeMillis();
                signKeyGenTime[index] += (end - begin);
                signKeySize[index] += PairingUtils.SerCipherParameter(signKey).length;
                begin = System.currentTimeMillis();
                Map<String, Long> detailTime = new HashMap<>();
                ABSCCiphertext abscCiphertext = absc.signcryption(abscPublicParam, signKey, signPolicy, encryptPolicy, bytesMsg, detailTime);
                end = System.currentTimeMillis();
                signcryptionTime[index] += end - begin;
                encryptTime[index] += detailTime.get("encryptTime");
                signTime[index] += detailTime.get("signTime");
                cipherTextSize[index] += PairingUtils.SerCipherParameter(abscCiphertext).length;
//            System.out.println("signcryption time:  " + (end - begin));
                begin = System.currentTimeMillis();
                byte[] res = absc.designcryption(abscPublicParam, abscCiphertext, signPolicy, encryptKey, detailTime);
                end = System.currentTimeMillis();
                designcryptionTime[index] += end - begin;
                verifyTime[index] += detailTime.get("verifyTime");
                decryptTime[index] += detailTime.get("decryptTime");
//            System.out.println("designcryption time:  " + (end - begin));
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
        datatmp.put("signKeyGenTime ", signKeyGenTime);
        datatmp.put("encryptKeyGenTime", encryptKeyGenTime);
        datatmp.put("signcryptionTime ", signcryptionTime);
        datatmp.put("encryptTime", encryptTime);
        datatmp.put("signTime", signTime);
        datatmp.put("designcryptionTime ", designcryptionTime);
        datatmp.put("decryptTime  ", decryptTime);
        datatmp.put("verifyTime ", verifyTime);
        datatmp.put("encryptKeySize ", encryptKeySize);
        datatmp.put("signKeySize ", signKeySize);
        datatmp.put("cipherTextSize ", cipherTextSize);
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
        String[] UattrTmp = new String[num * 2]; //universe attr
        String[] DattrTmp = new String[num]; //decrypt attr
        String[] SattrTmp = new String[num];//sign attr
        String signPolicyTmp = "";
        String encryptPolicyTmp = "";
        for (int i = 0; i < num - 1; i++) {
            SattrTmp[i] = String.valueOf(200 + i);
            DattrTmp[i] = String.valueOf(600 + i);
            signPolicyTmp += SattrTmp[i] + " and ";
            encryptPolicyTmp += DattrTmp[i] + " and ";
        }
        SattrTmp[num - 1] = String.valueOf(200 + num - 1);
        signPolicyTmp += String.valueOf(200 + num - 1);
        DattrTmp[num - 1] = String.valueOf(600 + num - 1);
        encryptPolicyTmp += String.valueOf(600 + num - 1);
        System.arraycopy(SattrTmp, 0, UattrTmp, 0, SattrTmp.length);
        System.arraycopy(DattrTmp, 0, UattrTmp, SattrTmp.length, DattrTmp.length);
        Uattr = UattrTmp;
        Dattr = DattrTmp;
        Sattr = SattrTmp;
        signPolicy = signPolicyTmp;
        encryptPolicy = "(" + signPolicyTmp + ")" + " or (" + encryptPolicyTmp + ")";
    }

    public void createRecord() {
        signKeyGenTime = new long[SIZE];
        encryptKeyGenTime = new long[SIZE];
        signcryptionTime = new long[SIZE];
        encryptTime = new long[SIZE];
        signTime = new long[SIZE];
        designcryptionTime = new long[SIZE];
        verifyTime = new long[SIZE];
        decryptTime = new long[SIZE];
        signKeySize = new long[SIZE];
        encryptKeySize = new long[SIZE];
        cipherTextSize = new long[SIZE];
    }
}

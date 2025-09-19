package test.finalTest.ABE;

import fsedit.pes.*;
import basic.ExcelUtil;
import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Pairing;
import it.unisa.dia.gas.plaf.jpbc.pairing.PairingFactory;
import junit.framework.TestCase;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

public class PESTest extends TestCase {
    private static final String default_path = "benchmarks/mytest/PES/";
    Integer SIZE = 30;
    //time

    long[] encryptKeyGenTime;
    long[] encryptTime;
    long[] sigTime;
    long[] sigSize;
    long[] verifyTime;
    long[] decryptTime;
    long[] cipherTextSize;
    long[] traceTime;

    long[] encryptKeySize;
    long[] ABEKeySize;
    long[] BloomFilterSize;

    String[] Uattr;
    String[] Sattr;
    String signPolicy;
    String encryptPolicy;
    String[] param = new String[]{"MNT159", "MNT224"};
    Pairing pairing;
    Integer roundNum = 1;

    public byte[] get20byte(int length) {
        byte[] bytes = new byte[length];
        for (int i = 0; i < length; i++) {
            bytes[i] = (byte) 0x61;
        }
        return bytes;
    }

    public void testAttrChange() {
        Integer maxAttrNum = 10;
        for (int j = 0; j < param.length; j++) {
            createRecord();
            pairing = PairingFactory.getPairing("params/" + param[j] + ".properties");
            for (int i = 0; i < maxAttrNum; i++) {
                one_type_attr(i, (i + 1) * 1, roundNum);
                System.out.println("=========================  " + i + " ========================");
            }
            String[] title = new String[maxAttrNum + 1];
            title[0] = "attrNum";
            for (int i = 1; i < title.length; i++) {
                title[i] = String.valueOf(i * 1);
            }
            String fileName = default_path + "computer_PES_attr_" + param[j] + ".xls";
            writeResultToExcel(maxAttrNum, roundNum, fileName, "PES", title);
        }
    }


    public void one_type_attr(int index, int attrNum, int roundNum) {
        getAttrs(attrNum);
        Element g = pairing.getG1().newRandomElement().getImmutable();
        Element h = pairing.getG2().newRandomElement().getImmutable();
        PES_guava pes = new PES_guava();
        int expectedInsertions = 1000;
        double fpp = 0.001;

        PESPublicKey mpk = pes.setup(pairing, Uattr, g, h, expectedInsertions, fpp);
        Element[] msk = pes.msk;
        Element m = pairing.getGT().newRandomElement().getImmutable();
        try {
            for (int k = 0; k < roundNum; k++) {
                long begin = System.currentTimeMillis();
                PESAttributeKey aks = pes.keygen(mpk, msk, Sattr, "id1");
                long end = System.currentTimeMillis();
                encryptKeyGenTime[index] += (end - begin);
//                encryptKeySize[index] += PairingUtils.SerCipherParameter(aks).length;
                Map<String, Long> detailSize = new HashMap<>();
                aks.getLen(detailSize);
                encryptKeySize[index] += detailSize.get("KeySize");
                ABEKeySize[index] += detailSize.get("ABEKeySize");
                BloomFilterSize[index] += detailSize.get("BloomFilterSize");

//                begin = System.currentTimeMillis();
//                PESCiphertext ct = pes.enc(mpk, m, encryptPolicy);
//                end = System.currentTimeMillis();
//                encryptTime[index] += end - begin;
//                cipherTextSize[index] += PairingUtils.SerCipherParameter(ct).length;
//
//                begin = System.currentTimeMillis();
//                Element decM = pes.dec(mpk, ct, aks);
//                end = System.currentTimeMillis();
//                decryptTime[index] += end - begin;
//
//                String sm = "hello world";
//                begin = System.currentTimeMillis();
//                PESSignature sigma = pes.sign(mpk, sm, signPolicy, aks);
//                end = System.currentTimeMillis();
//                sigTime[index] += end - begin;
//                sigSize[index] += PairingUtils.SerCipherParameter(sigma).length;
//
//                begin = System.currentTimeMillis();
//                Boolean res = pes.verify(mpk, signPolicy, sigma);
//                end = System.currentTimeMillis();
//                verifyTime[index] += end - begin;
//
//                begin = System.currentTimeMillis();
//                pes.trace(mpk, pes.tk, pes.st, sigma);
//                end = System.currentTimeMillis();
//                traceTime[index] += end - begin;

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
        datatmp.put("encryptKeyGenTime", encryptKeyGenTime);
        datatmp.put("sigTime ", sigTime);
        datatmp.put("encryptTime", encryptTime);
        datatmp.put("sigSize", sigSize);
        datatmp.put("decryptTime  ", decryptTime);
        datatmp.put("verifyTime ", verifyTime);
        datatmp.put("encryptKeySize ", encryptKeySize);
        datatmp.put("cipherTextSize ", cipherTextSize);
        datatmp.put("traceTime ", traceTime);
        datatmp.put("ABEKeySize ", ABEKeySize);
        datatmp.put("BloomFilterSize ", BloomFilterSize);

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
        String[] UattrTmp = new String[num + 1]; //universe attr
        String[] SattrTmp = new String[num];//sign attr
        String signPolicyTmp = "";
        String encryptPolicyTmp = "";
        for (int i = 0; i < num - 1; i++) {
            SattrTmp[i] = String.valueOf(200 + i);
            UattrTmp[i] = String.valueOf(200 + i);
            signPolicyTmp += SattrTmp[i] + " and ";
            encryptPolicyTmp += SattrTmp[i] + " and ";
        }
        SattrTmp[num - 1] = String.valueOf(200 + num - 1);
        UattrTmp[num - 1] = String.valueOf(200 + num - 1);
        UattrTmp[num] = String.valueOf(200 + num);
        signPolicyTmp += String.valueOf(200 + num - 1);
        encryptPolicyTmp += String.valueOf(200 + num - 1);
        Uattr = UattrTmp;
        Sattr = SattrTmp;
        signPolicy = signPolicyTmp;
        encryptPolicy = encryptPolicyTmp;
    }

    public void createRecord() {
        encryptKeyGenTime = new long[SIZE];
        encryptTime = new long[SIZE];
        sigTime = new long[SIZE];
        sigSize = new long[SIZE];
        verifyTime = new long[SIZE];
        decryptTime = new long[SIZE];
        encryptKeySize = new long[SIZE];
        cipherTextSize = new long[SIZE];
        traceTime = new long[SIZE];
        ABEKeySize = new long[SIZE];
        BloomFilterSize = new long[SIZE];
    }
}

package test.finalTest.ABE;

import fsedit.pes.*;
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

public class Water_CPABETest extends TestCase {
    private static final String default_path = "benchmarks/mytest/PES/";
    Integer SIZE = 30;
    //time

    long[] encryptKeyGenTime;
    long[] encryptTime;
    long[] decryptTime;
    long[] encryptKeySize;
    long[] cipherTextSize;

    String[] Uattr;
    String[] Sattr;
    String signPolicy;
    String encryptPolicy;
    String[] param = new String[]{"SS512", "SS768"};
    Pairing pairing;
    Integer roundNum = 1;


    public void testAttrChange() {
        Integer maxAttrNum = 10;
        for (int j = 0; j < param.length; j++) {
            createRecord();
            pairing = PairingFactory.getPairing("params/" + param[j] + ".properties");
            for (int i = 0; i < maxAttrNum; i++) {
                one_type_attr(i, (i + 1) * 2, roundNum);
                System.out.println("=========================  " + i + " ========================");
            }
            String[] title = new String[maxAttrNum + 1];
            title[0] = "attrNum";
            for (int i = 1; i < title.length; i++) {
                title[i] = String.valueOf(i * 2);
            }
            String fileName = default_path + "computer_CES_attr_" + param[j] + ".xls";
            writeResultToExcel(maxAttrNum, roundNum, fileName, "CES", title);
        }
    }


    public void one_type_attr(int index, int attrNum, int roundNum) {
        getAttrs(attrNum);
        Element g = pairing.getG1().newRandomElement().getImmutable();
        Element h = pairing.getG2().newRandomElement().getImmutable();
        Water_CPABE engine = new Water_CPABE();
        PESPublicKey mpk = engine.setup(pairing, Uattr, g, h);
        Element[] msk = engine.msk;
        Element m = pairing.getGT().newRandomElement().getImmutable();
        try {
            for (int k = 0; k < roundNum; k++) {
                long begin = System.currentTimeMillis();
                PESAttributeKey aks = engine.keygen(mpk, msk, Sattr,"id1");
                long end = System.currentTimeMillis();
                encryptKeyGenTime[index] += (end - begin);
                encryptKeySize[index] += PairingUtils.SerCipherParameter(aks).length;

                begin = System.currentTimeMillis();
                PESCiphertext ct = engine.enc(mpk, m, encryptPolicy);
                end = System.currentTimeMillis();
                encryptTime[index] += end - begin;
                cipherTextSize[index] += PairingUtils.SerCipherParameter(ct).length;

                begin = System.currentTimeMillis();
                Element decM = engine.dec(mpk, ct, aks);
                end = System.currentTimeMillis();
                decryptTime[index] += end - begin;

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
        datatmp.put("encryptTime", encryptTime);
        datatmp.put("decryptTime  ", decryptTime);
        datatmp.put("encryptKeySize ", encryptKeySize);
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
        String[] UattrTmp = new String[num +1]; //universe attr
        String[] SattrTmp = new String[num];//sign attr
        String signPolicyTmp = "";
        String encryptPolicyTmp = "";
        for (int i = 0; i < num-1; i++) {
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
        decryptTime = new long[SIZE];
        encryptKeySize = new long[SIZE];
        cipherTextSize = new long[SIZE];
    }

}

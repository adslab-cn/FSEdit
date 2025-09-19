package test.mytest;

import basic.ExcelUtil;
import basic.FAME.FAMEAttrSecretKey;
import basic.FileUtils;
import basic.PairParameterUtils;
import basic.PairingUtils;
import com.alibaba.fastjson.JSONObject;
import com.sun.deploy.util.StringUtils;
import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Pairing;
import junit.framework.TestCase;
import mytest.sp_absc.*;

import java.util.*;


public class SPABSCTest extends TestCase {
    private static final String default_path = "benchmarks/mytest/PASS/";
    String CHARSET_NAME = "UTF-8";
    Integer SIZE = 30;
    //time
    long[] encryptKeyGenTime = new long[SIZE];
    long[] sanKeyGenTime = new long[SIZE];
    long[] decryptKeyGenTime = new long[SIZE];

    long[] encryptTime = new long[SIZE];
    long[] encryptTime_abe = new long[SIZE];
    long[] encryptTime_abs = new long[SIZE];
    long[] encryptTime_eqs = new long[SIZE];
    long[] encryptTime_bls = new long[SIZE];

    long[] sanTime = new long[SIZE];
    long[] sanTime_abeDec = new long[SIZE];
    long[] sanTime_abe = new long[SIZE];
    long[] sanTime_abs = new long[SIZE];
    long[] sanTime_eqs = new long[SIZE];
    long[] sanTime_bls = new long[SIZE];

    long[] decryptTime = new long[SIZE];
    long[] decryptTime_abe = new long[SIZE];
    long[] decryptTime_abs = new long[SIZE];
    long[] decryptTime_eqs = new long[SIZE];
    long[] decryptTime_bls = new long[SIZE];
    //size
    long[] encryptKeySize = new long[SIZE];
    long[] sanKeySize = new long[SIZE];
    long[] decryptKeySize= new long[SIZE];

    long[] encryptSize = new long[SIZE];
    long[] sanSize = new long[SIZE];

    String[] signAttr;
    Element[] S;
    String[] decryptAttr;
    String encryptPolicy;
    String signPolicy;

    List<String> totalMsg = new ArrayList<>();
    List<byte[]> totalMsgByte = new ArrayList<byte[]>();
    List<Integer> am;
    List<Integer> dm;
    Integer roundNum = 3;
    //test the attribute change
    public void testAttrChange() {
        Integer maxAttrNum = 10;
        am = new ArrayList<>(Arrays.asList(0, 1, 2));
        dm = new ArrayList<>(Arrays.asList(0, 1));
        byte[] bytes = FileUtils.createSmallFile(20480);//this is 20KB 1KB = 1024
        for (int i = 0; i < 10; i++) {
            totalMsgByte.add(bytes);
            totalMsg.add(String.valueOf(bytes));
        }
        for (int i = 0; i < maxAttrNum; i++) {
            one_type_attr(i, (i+1)*10, roundNum, 10);
            System.out.println("=========================  "+i+" ========================");
        }
        String[] title = new String[maxAttrNum+1];
        title[0] = "attrNum";
        for(int i=1;i<title.length;i++){
            title[i] = String.valueOf(i*10);
        }
        writeResultToExcel(maxAttrNum,roundNum,default_path + "computer_SPABSC_attr.xls","SPABSC",title);
    }

    //test the L change
    public void testMsgNumChange() {
        Integer maxMsgNum = 10;
        am = new ArrayList<>(Arrays.asList(0, 1, 2));
        dm = new ArrayList<>(Arrays.asList(0, 1));

        byte[] bytes = FileUtils.createSmallFile(20480);
        for (int i = 0; i < 500; i++) {
            totalMsgByte.add(bytes);
            totalMsg.add(String.valueOf(bytes));
        }
        for (int i = 0; i < maxMsgNum; i++) {
            one_type_attr(i, 5, roundNum, (i+1) * 50);
            System.out.println("=========================  "+i+" ========================");
        }

        String[] title = new String[maxMsgNum+1];
        title[0] = "msgNum";
        for(int i=1;i<title.length;i++){
            title[i] = String.valueOf(i*50);
        }
        String fileName = default_path + "computer_SPABSC_msgNum.xls";
        writeResultToExcel(maxMsgNum,roundNum,default_path + "computer_SPABSC_msgNum.xls","SPABSC",title);
    }

    public void writeResultToExcel(int num,int roundNum,String fileName,String sheetName,String[] title){
        Map<String,long []> datatmp = new HashMap<>();
        datatmp.put("encryptKeyGenTime ",encryptKeyGenTime );
        datatmp.put("sanKeyGenTime",sanKeyGenTime);
        datatmp.put("decryptKeyGenTime",decryptKeyGenTime);

        datatmp.put("encryptTime",encryptTime);
        datatmp.put("encryptTime_abs ",encryptTime_abs);
        datatmp.put("encryptTime_abe  ",encryptTime_abe );
        datatmp.put("encryptTime_eqs ",encryptTime_eqs );
        datatmp.put("encryptTime_bls ",encryptTime_bls );

        datatmp.put("sanTime ",sanTime );
        datatmp.put("sanTime_abs  ",sanTime_abs  );
        datatmp.put("sanTime_abeDec  ",sanTime_abeDec  );
        datatmp.put("sanTime_abe  ",sanTime_abe  );
        datatmp.put("sanTime_eqs ",sanTime_eqs );
        datatmp.put("sanTime_bls ",sanTime_bls );

        datatmp.put("decryptTime ",decryptTime );
        datatmp.put("decryptTime_abe ",decryptTime_abe );
        datatmp.put("decryptTime_abs  ",decryptTime_abs );
        datatmp.put("decryptTime_eqs ",decryptTime_eqs );
        datatmp.put("decryptTime_bls ",decryptTime_bls );

        datatmp.put("encryptKeySize ",encryptKeySize );
        datatmp.put("sanKeySize ",sanKeySize );
        datatmp.put("decryptKeySize ",decryptKeySize );

        datatmp.put("encryptSize",encryptSize );
        datatmp.put("sanSize ",sanSize);

        List<List<String>> data= new ArrayList<>();
        for(String x: datatmp.keySet()){
            List<String> li = new ArrayList<>();
            li.add(x);
            long [] tmp = datatmp.get(x);
            for(int i=0;i<num;i++){
                li.add(String.valueOf(tmp[i] / roundNum));
            }
            data.add(li);
        }
        ExcelUtil excelUtil = new ExcelUtil();
        excelUtil.writeToExcel(data,fileName,sheetName,title);
    }


    public void one_type_attr(int index, int attrNum, int roundNum, int msgLen) {
        Pairing pairing = PairParameterUtils.getPairingFromString("d_param");//asymmetric
        getAttrs(attrNum,pairing);
        //original message
        List<byte[]> msgByte = totalMsgByte.subList(0, msgLen);
        List<String> msg = totalMsg.subList(0, msgLen);
        String message = StringUtils.join(msg, ",");

        //sanitized message
        List<byte[]> msgByteChg = msgByte;
        byte[] byte1 = msgByteChg.get(0);
        byte1[1]= '1';
        msgByteChg.set(0, byte1);
        byte1 = msgByteChg.get(1);
        byte1[1]= '2';
        msgByteChg.set(1, byte1);
        List<String> msgChg = msg;
        msgChg.set(0, String.valueOf( msgByteChg.get(0) ));
        msgChg.set(1, String.valueOf( msgByteChg.get(1)));

        String messageChg = StringUtils.join(msgChg, ",");
        SPABSC spabsc = new SPABSC();
        SPABSCPublicParam spabscPublicParam = spabsc.setup(pairing,msgLen,attrNum,10,50);
        try {
            for (int k = 0; k < roundNum; k++) {
                long begin = System.currentTimeMillis();
                SPABSCEncryptionKey encryptionKey = spabsc.EKGen(spabscPublicParam,signAttr,S);
                long end = System.currentTimeMillis();
                encryptKeyGenTime[index] += end - begin;
                encryptKeySize[index] += PairingUtils.SerCipherParameter(encryptionKey).length;
                begin = System.currentTimeMillis();
                SPABSCSanitizeKey sanitizeKey = spabsc.SKGen(spabscPublicParam,signAttr,S);
                end = System.currentTimeMillis();
                sanKeyGenTime[index] += end - begin;
                sanKeySize[index] += PairingUtils.SerCipherParameter(sanitizeKey).length;
                begin = System.currentTimeMillis();
                FAMEAttrSecretKey decryptKey = spabsc.DKGen(spabscPublicParam,decryptAttr);
                end = System.currentTimeMillis();
                decryptKeyGenTime[index] += end - begin;
                decryptKeySize[index] += PairingUtils.SerCipherParameter(decryptKey).length;

                begin = System.currentTimeMillis();
                Map<String, Long> detailTime = new HashMap<>();
                PABSCCipherText cipherText = spabsc.encrypt(spabscPublicParam,encryptionKey,message,msgByte,encryptPolicy,signPolicy,am,detailTime);
                end = System.currentTimeMillis();
                encryptTime[index] += end - begin;
                encryptTime_abe[index] += detailTime.get("abeTime");
                encryptTime_abs[index] += detailTime.get("absTime");
                encryptTime_eqs[index] += detailTime.get("eqsTime");
                encryptTime_bls[index] += detailTime.get("blsTime");
                encryptSize[index] += PairingUtils.SerCipherParameter(cipherText).length;

                begin = System.currentTimeMillis();
                PABSCCipherText cipherTextChg = spabsc.sanitize(spabscPublicParam,cipherText,encryptionKey,sanitizeKey,messageChg,msgByteChg,signPolicy,dm,detailTime);
                end = System.currentTimeMillis();
                sanTime[index] += end - begin;
                sanTime_abeDec[index] += detailTime.get("abeDecTime");
                sanTime_abe[index] += detailTime.get("abeChgTime");
                sanTime_abs[index] += detailTime.get("absChgTime");
                sanTime_eqs[index] += detailTime.get("eqsChgTime");
                sanTime_bls[index] += detailTime.get("blsChgTime");
                sanSize[index] += PairingUtils.SerCipherParameter(cipherTextChg).length;
                begin = System.currentTimeMillis();
                JSONObject re2 = spabsc.decrypt(spabscPublicParam,cipherTextChg,encryptionKey,decryptKey,detailTime);
                end = System.currentTimeMillis();
                decryptTime[index] += end - begin;
                decryptTime_abe[index] += detailTime.get("abeDecTime");
                decryptTime_abs[index] += detailTime.get("absVerifyTime");
                decryptTime_eqs[index] += detailTime.get("eqsVerifyTime");
                decryptTime_bls[index] += detailTime.get("blsVerifyTime");
            }
        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    public void getAttrs(Integer num,Pairing pairing) {
        String[] signAttrTmp = new String[num];
        String[] encryptAttrsTmp = new String[num];
        Element[] STmp= new Element[num];
        String signPolicyTmp = "";
        String encryptPolicyTmp = "";
        for (int i = 0; i < num - 1; i++) {
            encryptAttrsTmp[i] = String.valueOf(500 + i);
            encryptPolicyTmp += encryptAttrsTmp[i] + " and ";

            signAttrTmp[i] = String.valueOf(200 + i);
            signPolicyTmp += signAttrTmp[i] + " and ";
            STmp[i] = pairing.getZr().newElement(i+1).getImmutable();
        }
        encryptAttrsTmp[num - 1] = String.valueOf(500 + num - 1);
        encryptPolicyTmp += String.valueOf(500 + num - 1);

        signAttrTmp[num - 1] = String.valueOf(200 + num - 1);
        signPolicyTmp +=String.valueOf(200 + num - 1);
        STmp[num - 1] = pairing.getZr().newElement(num ).getImmutable();

        signAttr = signAttrTmp;
        decryptAttr = encryptAttrsTmp;
        signPolicy = signPolicyTmp;
        String policy = "(("+signPolicyTmp+") or ("+encryptPolicyTmp+"))";
        encryptPolicy= policy;
        S = STmp;
    }
}


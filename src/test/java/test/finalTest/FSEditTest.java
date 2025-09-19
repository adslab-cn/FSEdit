package test.finalTest;

import fsedit.*;
import fsedit.pes.PESAttributeKey;
import basic.ExcelUtil;
import basic.PairingUtils;
import basic.SerializeUtils;
import com.sun.deploy.util.StringUtils;
import it.unisa.dia.gas.jpbc.Pairing;
import it.unisa.dia.gas.plaf.jpbc.pairing.PairingFactory;
import junit.framework.TestCase;

import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStreamWriter;
import java.util.*;


public class FSEditTest extends TestCase {
    private static final String default_path = "benchmarks/mytest/FSEdit/";
    String CHARSET_NAME = "UTF-8";
    Integer SIZE = 30;
    //time
    long[] encryptKeyGenTime;
    long[] encryptKeyGenTime_pes;
    long[] encryptKeyGenTime_aeq;
    long[] sanKeyGenTime;
    long[] encryptTime;
    long[] sanTime;
    long[] decryptTime;

    long[] encryptTime_pesSig;
    long[] encryptTime_pesEnc;
    long[] encryptTime_pesEncMsg;
    long[] encryptTime_aeq;
    long[] encryptTime_bls;

    long[] decryptTime_pesSig;
    long[] decryptTime_pesDecMsg;
    long[] decryptTime_aeq;
    long[] decryptTime_bls;

    long[] sanTime_pesDec;
    long[] sanTime_pesEnc;
    long[] sanTime_pesEncMsg;
    long[] sanTime_aeq;
    long[] sanTime_bls;

    long[] encryptKeySize;
    long[] sanKeySize;
    long[] pubKeySize;
    long[] encSize;

    List<String> U;
    List<String> R;//signAttr
    List<String> S;//decryptAttr

    String encryptPolicy;
    String signPolicy;

    List<String> totalMsg = new ArrayList<>();
    List<byte[]> totalMsgByte;

    Integer roundNum = 1;
//    String[] param = new String[]{"MNT224"};
    String[] param = new String[]{"MNT159", "MNT224"};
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
            for (int i = 0; i < maxAttrNum; i++) {
                one_type_attr(i, (i + 1) * 1, roundNum, 10);
                System.out.println("=========================  " + i + " ========================");
            }
            String[] title = new String[maxAttrNum + 1];
            title[0] = "attrNum";
            for (int i = 1; i < title.length; i++) {
                title[i] = String.valueOf(i * 1);
            }
            String fileName = default_path + "computer_FSEdit_attr_" + param[j] + ".xls";
            writeResultToExcel(maxAttrNum, roundNum, fileName, "fsedit", title);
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
            for (int i = 0; i < maxMsgNum; i++) {
                one_type_msgLen(i, 5, roundNum, (i + 1) * 10);
                System.out.println("=========================  " + i + " ========================");
            }
            String[] title = new String[maxMsgNum + 1];
            title[0] = "msgNum";
            for (int i = 1; i < title.length; i++) {
                title[i] = String.valueOf(i * 10);
            }
            String fileName = default_path + "computer_FSEdit_msgNum_" + param[j] + ".xls";
            writeResultToExcel(maxMsgNum, roundNum, fileName, "fsedit", title);
        }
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

    //the average time of puncture
    public void testPuncTime(){
        createRecord();
        getAttrs(2, 5);
        String[] U1 = U.toArray(new String[U.size()]);
        String[] R1 = R.toArray(new String[R.size()]);
        String[] S1 = S.toArray(new String[S.size()]);
        int expectedInsertions = 1000;
        double fpp = 0.001;
        FSEdit_guava fsEdit = new FSEdit_guava();
        for (int j = 0; j < param.length; j++) {
            pairing = PairingFactory.getPairing("params/" + param[j] + ".properties");
            FSEditMasterPublicKey mpk = fsEdit.setup(pairing, U1, expectedInsertions, fpp, 10);
            FSEditPublicKey pk = mpk.getPk();
            FSEditMasterKey mk = mpk.getMk();
            long begin = System.currentTimeMillis();
            PESAttributeKey sks = fsEdit.skgen(pk, mk, S1,"ID_"+String.valueOf(j));
            long end = System.currentTimeMillis();
            long puncTime =0;
            int num=500;
            begin = System.currentTimeMillis();
            PESAttributeKey tmp = sks;
            for(int i=0;i<num;i++) {
                tmp=fsEdit.skpun(pk, String.valueOf(123*i),tmp);
            }
            end = System.currentTimeMillis();
            puncTime =end-begin;
            String fileName = default_path + "computer_FSEdit_puncTime_" + param[j] + ".txt";
            try {
                File file = new File(fileName);
                if (!file.exists()) {
                    file.createNewFile();
                }
                FileOutputStream fos1=new FileOutputStream(file);
                OutputStreamWriter dos1=new OutputStreamWriter(fos1);
                dos1.write("puncTime is: "+String.valueOf(puncTime/num));
                dos1.close();
            }catch (Exception e){
                e.printStackTrace();
            }
        }
    }

    //穿刺参数对私钥大小的影响
    public void testPuncSecretKeySize(){
        createRecord();
        getAttrs(2, 5);
        String[] U1 = U.toArray(new String[U.size()]);
        String[] R1 = R.toArray(new String[R.size()]);
        String[] S1 = S.toArray(new String[S.size()]);
        int[] expectedInsertions = new int[]{1000,2000,3000,4000,5000};
        double[] fpp = new double[]{0.001,0.0001};
        FSEdit_guava fsEdit = new FSEdit_guava();
        for (int j = 0; j < param.length; j++) {
            pairing = PairingFactory.getPairing("params/" + param[j] + ".properties");
            String fileName = default_path + "computer_FSEdit_punSecretKeySize_" + param[j] + ".txt";
            try {
                long[][] res = new long[2][5];
//                for(int i=0;i<roundNum;i++){
//                    System.out.println("=========================round   " + i + " ========================");
                    for(int k=0;k<fpp.length;k++){
                        for(int l=0;l<expectedInsertions.length;l++){
                            System.out.println("expectedInsertions: "+expectedInsertions[l]+"  ,fpp: "+ fpp[k]);
                            FSEditMasterPublicKey mpk = fsEdit.setup(pairing, U1, expectedInsertions[l], fpp[k], 10);
                            FSEditPublicKey pk = mpk.getPk();
                            FSEditMasterKey mk = mpk.getMk();
                            PESAttributeKey sks = fsEdit.skgen(pk, mk, S1,"ID_"+String.valueOf(k));
                            long tmp=PairingUtils.SerCipherParameter(sks).length;
                            res[k][l]+=tmp;
                        }
                    }
//                }
                String out = "";
                for(int i=0;i<res.length;i++){
                    out+=String.valueOf(fpp[i])+": ";
                    for(int k=0;k<res[0].length;k++){
//                        res[i][k] = res[i][k]/roundNum;
                        out+=String.valueOf(res[i][k])+" ";
                    }
                }
                File file = new File(fileName);
                if (!file.exists()) {
                    file.createNewFile();
                }
                FileOutputStream fos1=new FileOutputStream(file);
                OutputStreamWriter dos1=new OutputStreamWriter(fos1);
                dos1.write(out);
                dos1.close();
            }catch (Exception e){
                e.printStackTrace();
            }
        }
    }

    //test the impact of puncture on the san time
    public void testPuncSanChange() {
        Integer puncNum = 10;
        for (int j = 0; j < param.length; j++) {
            createRecord();
            pairing = PairingFactory.getPairing("params/" + param[j] + ".properties");
            for (int i = 0; i < 100; i++) {
                byte[] bytes = get20byte();
                totalMsgByte.add(bytes);
                totalMsg.add(String.valueOf(bytes));
            }
            for (int i = 0; i < puncNum; i++) {
                one_puncSan(i, 5, roundNum, 10,(i+1)*50);
                System.out.println("=========================  " + i + " ========================");
            }
            String[] title = new String[puncNum + 1];
            title[0] = "puncNum";
            for (int i = 1; i < title.length; i++) {
                title[i] = String.valueOf(i * 50);
            }
            String fileName = default_path + "computer_FSEdit_puncSan_" + param[j] + ".xls";
            writeResultToExcel(puncNum, roundNum, fileName, "fsedit", title);
        }
    }

    public void one_sanitize(int index, int attrNum, int roundNum, int msgLen, int sanBlock) {
        getAttrs(2, attrNum);
        List<byte[]> msgByte = totalMsgByte.subList(0, msgLen);
        List<String> msg = totalMsg.subList(0, msgLen);
        String message = StringUtils.join(msg, ",");
        int amLength = msgLen / 10;//10% adm
        List<Integer> am = new ArrayList<>();
        for (int i = 0; i < amLength; i++) {
            am.add(i);
        }
        int dmLength = (amLength / 10) * sanBlock;//1% mod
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
        String[] U1 = U.toArray(new String[U.size()]);
        String[] R1 = R.toArray(new String[R.size()]);
        String[] S1 = S.toArray(new String[S.size()]);
//        int n = 50;
//        int kn = 10;
//        int[] param = new int[]{n, kn};
        String T = encryptPolicy;
        String P = signPolicy;
        String tao = "tao";
        int expectedInsertions = 1000;
        double fpp = 0.001;
        FSEdit_guava fsEdit = new FSEdit_guava();
        FSEditMasterPublicKey mpk = fsEdit.setup(pairing, U1, expectedInsertions, fpp, msgLen);
//        FSEdit fsEdit = new FSEdit();
//        FSEditMasterPublicKey mpk= fsEdit.setup(pairing,U1,param,msgLen);
        FSEditPublicKey pk = mpk.getPk();
        FSEditMasterKey mk = mpk.getMk();
        try {
            Map<String, Long> detailTime =new HashMap<>();
            long begin = System.currentTimeMillis();
            FSEditSignKey ekr = fsEdit.ekgen(pk, mk, R1,"ID_san_"+String.valueOf(attrNum),detailTime);
            long end = System.currentTimeMillis();
            encryptKeyGenTime[index] += 0;
            encryptKeySize[index] += 0;//PairingUtils.SerCipherParameter(ekr).length;
            begin = System.currentTimeMillis();
            PESAttributeKey sks = fsEdit.skgen(pk, mk, S1,"ID_san_"+String.valueOf(attrNum+1));
            end = System.currentTimeMillis();
            sanKeyGenTime[index] += 0;
            sanKeySize[index] += 0;//PairingUtils.SerCipherParameter(sks).length;
            begin = System.currentTimeMillis();
            FSEditCiphertext ct = fsEdit.encrypt(pk, tao, msgByte, T, P, am, ekr,detailTime);
            end = System.currentTimeMillis();
            encryptTime[index] += 0;
            for (int k = 0; k < roundNum; k++) {
                begin = System.currentTimeMillis();
                detailTime =new HashMap<>();
                FSEditCiphertext ctChg = fsEdit.sanitize(pk, T, ct.getPi(), tao, msgByteChg, dm, sks,detailTime);
                end = System.currentTimeMillis();
                sanTime[index] += end - begin;
                sanTime_pesDec[index] +=  detailTime.get("pesDecTime");
                sanTime_pesEnc[index] +=  detailTime.get("pesEncTime");
                sanTime_pesEncMsg[index] +=  detailTime.get("pesEncMsgTime");
                sanTime_aeq[index] +=  detailTime.get("aeqTime");
                sanTime_bls[index] +=  detailTime.get("blsTime");
                begin = System.currentTimeMillis();
                detailTime =new HashMap<>();
                String retao1 = fsEdit.dec(pk, ctChg, sks,detailTime);
                end = System.currentTimeMillis();
                decryptTime[index] += end - begin;
                decryptTime_pesSig[index] +=  detailTime.get("pesVerifyTime");
                decryptTime_pesDecMsg[index] +=  detailTime.get("pesDecTime");
                decryptTime_aeq[index] +=  detailTime.get("aeqTime");
                decryptTime_bls[index] +=  detailTime.get("blsTime");
            }
        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    public void writeResultToExcel(int num, int roundNum, String fileName, String sheetName, String[] title) {
        Map<String, long[]> datatmp = new HashMap<>();
        datatmp.put("encryptKeyGenTime ", encryptKeyGenTime);
        datatmp.put("encryptKeyGenTime_pes ", encryptKeyGenTime_pes);
        datatmp.put("encryptKeyGenTime_aeq ", encryptKeyGenTime_aeq);
        datatmp.put("sanKeyGenTime", sanKeyGenTime);

        datatmp.put("encryptTime", encryptTime);
        datatmp.put("sanTime ", sanTime);
        datatmp.put("decryptTime ", decryptTime);


        datatmp.put("encryptTime_pesSig ", encryptTime_pesSig);
        datatmp.put("encryptTime_pesEnc ", encryptTime_pesEnc);
        datatmp.put("encryptTime_pesEncMsg ", encryptTime_pesEncMsg);
        datatmp.put("encryptTime_aeq", encryptTime_aeq);
        datatmp.put("encryptTime_bls", encryptTime_bls);

        datatmp.put("sanTime_pesDec ", sanTime_pesDec);
        datatmp.put("sanTime_pesEnc ", sanTime_pesEnc);
        datatmp.put("sanTime_pesEncMsg ", sanTime_pesEncMsg);
        datatmp.put("sanTime_aeq", sanTime_aeq);
        datatmp.put("sanTime_bls", sanTime_bls);

        datatmp.put("decryptTime_pesSig ", decryptTime_pesSig);
        datatmp.put("decryptTime_pesDec ", decryptTime_pesDecMsg);
        datatmp.put("decryptTime_aeq ", decryptTime_aeq);
        datatmp.put("decryptTime_bls", decryptTime_bls);

        datatmp.put("encryptKeySize ", encryptKeySize);
        datatmp.put("sanKeySize ", sanKeySize);
        datatmp.put("pubKeySize ", pubKeySize);
        datatmp.put("encSize ", encSize);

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

    public void one_puncSan(int index, int attrNum, int roundNum, int msgLen,int puncNum) {
        getAttrs(2, attrNum);
        List<byte[]> msgByte = totalMsgByte.subList(0, msgLen);
        List<String> msg = totalMsg.subList(0, msgLen);
        String message = StringUtils.join(msg, ",");
        int amLength = msgLen / 10;//10% adm
        List<Integer> am = new ArrayList<>();
        for (int i = 0; i < amLength; i++) {
            am.add(i);
        }
        int dmLength = amLength / 10;//1% mod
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
        String[] U1 = U.toArray(new String[U.size()]);
        String[] R1 = R.toArray(new String[R.size()]);
        String[] S1 = S.toArray(new String[S.size()]);

//        int[] param = new int[]{n, kn};
        String T = encryptPolicy;
        String P = signPolicy;
        String tao = "tao";
        int expectedInsertions = 1000;
        double fpp = 0.001;
        FSEdit_guava fsEdit = new FSEdit_guava();
        FSEditMasterPublicKey mpk = fsEdit.setup(pairing, U1, expectedInsertions, fpp, msgLen);
        FSEditPublicKey pk = mpk.getPk();
        FSEditMasterKey mk = mpk.getMk();
        try {
            Map<String, Long> detailTime =new HashMap<>();
            long begin = System.currentTimeMillis();
            FSEditSignKey ekr = fsEdit.ekgen(pk, mk, R1,"ID_pun_"+String.valueOf(puncNum),detailTime);
            long end = System.currentTimeMillis();
            begin = System.currentTimeMillis();
            FSEditCiphertext ct = fsEdit.encrypt(pk, tao, msgByte, T, P, am, ekr,detailTime);
            end = System.currentTimeMillis();
            encryptTime[index] += 0;
            for (int k = 0; k < roundNum; k++) {
                PESAttributeKey sks = fsEdit.skgen(pk, mk, S1,"ID_pun_"+String.valueOf(puncNum+1));
                for(int i=0;i<puncNum;i++) {
                    sks=fsEdit.skpun(pk, String.valueOf(123*i),sks);
                }
                sanKeySize[index] += PairingUtils.SerCipherParameter(sks).length;
                begin = System.currentTimeMillis();
                detailTime =new HashMap<>();
                FSEditCiphertext ctChg = fsEdit.sanitize(pk, T, ct.getPi(), tao, msgByteChg, dm, sks,detailTime);
                end = System.currentTimeMillis();
                sanTime[index] += end - begin;
                sanTime_pesDec[index] +=  detailTime.get("pesDecTime");
                sanTime_pesEnc[index] +=  detailTime.get("pesEncTime");
                sanTime_pesEncMsg[index] +=  detailTime.get("pesEncMsgTime");
                sanTime_aeq[index] +=  detailTime.get("aeqTime");
                sanTime_bls[index] +=  detailTime.get("blsTime");
                begin = System.currentTimeMillis();
                detailTime =new HashMap<>();
                String retao1 = fsEdit.dec(pk, ctChg, sks,detailTime);
                end = System.currentTimeMillis();
                decryptTime[index] += end - begin;
                decryptTime_pesSig[index] +=  detailTime.get("pesVerifyTime");
                decryptTime_pesDecMsg[index] +=  detailTime.get("pesDecTime");
                decryptTime_aeq[index] +=  detailTime.get("aeqTime");
                decryptTime_bls[index] +=  detailTime.get("blsTime");
            }
        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    public void one_type_attr(int index, int attrNum, int roundNum, int msgLen) {
        getAttrs(attrNum, attrNum);
        List<byte[]> msgByte = totalMsgByte.subList(0, msgLen);
        List<String> msg = totalMsg.subList(0, msgLen);
        String message = StringUtils.join(msg, ",");
        int amLength = msgLen / 10;//10% adm
        List<Integer> am = new ArrayList<>();
        for (int i = 0; i < amLength; i++) {
            am.add(i);
        }
        int dmLength = amLength / 10;//1% mod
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
        String[] U1 = U.toArray(new String[U.size()]);
        String[] R1 = R.toArray(new String[R.size()]);
        String[] S1 = S.toArray(new String[S.size()]);

        int n = 50;
        int kn = 10;
        int[] param = new int[]{n, kn};

        String T = encryptPolicy;
        String P = signPolicy;
        String tao = "tao";
        int expectedInsertions = 1000;
        double fpp = 0.001;
        FSEdit_guava fsEdit = new FSEdit_guava();
        FSEditMasterPublicKey mpk = fsEdit.setup(pairing, U1, expectedInsertions, fpp, msgLen);
//        FSEdit fsEdit = new FSEdit();
//        FSEditMasterPublicKey mpk= fsEdit.setup(pairing,U1,param,msgLen);
        FSEditPublicKey pk = mpk.getPk();
//        pubKeySize[index]= pk.getLen()*roundNum;
        Map<String, Long> detailSize = new HashMap<>();
        pk.getLen(detailSize);
        pubKeySize[index]= detailSize.get("pubKeySize")*roundNum;
        FSEditMasterKey mk = mpk.getMk();
        try {
            for (int k = 0; k < roundNum; k++) {
                Map<String, Long> detailTime =new HashMap<>();
                long begin = System.currentTimeMillis();
                FSEditSignKey ekr = fsEdit.ekgen(pk, mk, R1,"ID_attr_"+String.valueOf(attrNum),detailTime);//encryptor key
                long end = System.currentTimeMillis();
//                System.out.println("encryptKeyGenTime: "+(end - begin));
                encryptKeyGenTime[index] += end - begin;
                encryptKeyGenTime_pes[index] +=detailTime.get("pesKgenTime");
                encryptKeyGenTime_aeq[index] +=detailTime.get("aeqKgenTime");

                encryptKeySize[index] += PairingUtils.SerCipherParameter(ekr).length;
                begin = System.currentTimeMillis();
                detailTime =new HashMap<>();
                PESAttributeKey sks = fsEdit.skgen(pk, mk, S1,"ID_attr_"+String.valueOf(attrNum+1));//sanitizer key
                end = System.currentTimeMillis();
                sanKeyGenTime[index] += end - begin;
                sanKeySize[index] += PairingUtils.SerCipherParameter(sks).length;
                begin = System.currentTimeMillis();
                detailTime =new HashMap<>();
                FSEditCiphertext ct = fsEdit.encrypt(pk, tao, msgByte, T, P, am, ekr,detailTime);
                end = System.currentTimeMillis();
                encryptTime[index] += end - begin;
                encryptTime_pesSig[index] +=  detailTime.get("pesSigTime");
                encryptTime_pesEnc[index] +=  detailTime.get("pesEncTime");
                encryptTime_pesEncMsg[index] +=  detailTime.get("pesEncMsgTime");
                encryptTime_aeq[index] +=  detailTime.get("aeqTime");
                encryptTime_bls[index] +=  detailTime.get("blsTime");
                encSize[index] +=SerializeUtils.serializeToByte(ct).length;
                begin = System.currentTimeMillis();
//                String retao = fsEdit.dec(pk, ct, sks);
                detailTime =new HashMap<>();
                FSEditCiphertext ctChg = fsEdit.sanitize(pk, T, ct.getPi(), tao, msgByteChg, dm, sks,detailTime);
                end = System.currentTimeMillis();
                sanTime[index] += end - begin;
                sanTime_pesDec[index] +=  detailTime.get("pesDecTime");
                sanTime_pesEnc[index] +=  detailTime.get("pesEncTime");
                sanTime_pesEncMsg[index] +=  detailTime.get("pesEncMsgTime");
                sanTime_aeq[index] +=  detailTime.get("aeqTime");
                sanTime_bls[index] +=  detailTime.get("blsTime");

                begin = System.currentTimeMillis();
                detailTime =new HashMap<>();
                String retao1 = fsEdit.dec(pk, ctChg, sks,detailTime);
                end = System.currentTimeMillis();
                decryptTime[index] += end - begin;
                decryptTime_pesSig[index] +=  detailTime.get("pesVerifyTime");
                decryptTime_pesDecMsg[index] +=  detailTime.get("pesDecTime");
                decryptTime_aeq[index] +=  detailTime.get("aeqTime");
                decryptTime_bls[index] +=  detailTime.get("blsTime");
            }
        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    public void one_type_msgLen(int index, int attrNum, int roundNum, int msgLen) {
        getAttrs(2, attrNum);
        List<byte[]> msgByte = totalMsgByte.subList(0, msgLen);
        List<String> msg = totalMsg.subList(0, msgLen);
        String message = StringUtils.join(msg, ",");
        int amLength = msgLen / 10;//10% adm
        List<Integer> am = new ArrayList<>();
        for (int i = 0; i < amLength; i++) {
            am.add(i);
        }
        int dmLength = amLength / 10;//1% mod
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
        String[] U1 = U.toArray(new String[U.size()]);
        String[] R1 = R.toArray(new String[R.size()]);
        String[] S1 = S.toArray(new String[S.size()]);

        int n = 50;
        int kn = 10;
        int[] param = new int[]{n, kn};

        String T = encryptPolicy;
        String P = signPolicy;
        String tao = "tao";
        int expectedInsertions = 1000;
        double fpp = 0.001;
        FSEdit_guava fsEdit = new FSEdit_guava();
        FSEditMasterPublicKey mpk = fsEdit.setup(pairing, U1, expectedInsertions, fpp, msgLen);
//        FSEdit fsEdit = new FSEdit();
//        FSEditMasterPublicKey mpk= fsEdit.setup(pairing,U1,param,msgLen);
        FSEditPublicKey pk = mpk.getPk();
        FSEditMasterKey mk = mpk.getMk();
        try {
            Map<String, Long> detailTime =new HashMap<>();
            long begin = System.currentTimeMillis();
            FSEditSignKey ekr = fsEdit.ekgen(pk, mk, R1,"ID_msgLen_"+String.valueOf(attrNum),detailTime);
            long end = System.currentTimeMillis();
            encryptKeyGenTime[index] += 0;//end - begin;
            encryptKeySize[index] = PairingUtils.SerCipherParameter(ekr).length*roundNum;
            begin = System.currentTimeMillis();
            PESAttributeKey sks = fsEdit.skgen(pk, mk, S1,"ID_msgLen_"+String.valueOf(attrNum));
            end = System.currentTimeMillis();
            sanKeyGenTime[index] += 0;//end - begin;
            sanKeySize[index] =PairingUtils.SerCipherParameter(sks).length*roundNum;
//            pubKeySize[index]=pk.getLen()*roundNum;
            Map<String, Long> detailSize = new HashMap<>();
            pk.getLen(detailSize);
            pubKeySize[index]= detailSize.get("pubKeySize")*roundNum;
            for (int k = 0; k < roundNum; k++) {
                begin = System.currentTimeMillis();
                detailTime =new HashMap<>();
                FSEditCiphertext ct = fsEdit.encrypt(pk, tao, msgByte, T, P, am, ekr,detailTime);
                end = System.currentTimeMillis();
                encryptTime[index] += end - begin;
                encryptTime_pesSig[index] +=  detailTime.get("pesSigTime");
                encryptTime_pesEnc[index] +=  detailTime.get("pesEncTime");
                encryptTime_pesEncMsg[index] +=  detailTime.get("pesEncMsgTime");
                encryptTime_aeq[index] +=  detailTime.get("aeqTime");
                encryptTime_bls[index] +=  detailTime.get("blsTime");
                encSize[index] +=SerializeUtils.serializeToByte(ct).length;
                begin = System.currentTimeMillis();
//                String retao = fsEdit.dec(pk, ct, sks);
                detailTime =new HashMap<>();
                FSEditCiphertext ctChg = fsEdit.sanitize(pk, T, ct.getPi(), tao, msgByteChg, dm, sks,detailTime);
                end = System.currentTimeMillis();
                sanTime[index] += end - begin;
                sanTime_pesDec[index] +=  detailTime.get("pesDecTime");
                sanTime_pesEnc[index] +=  detailTime.get("pesEncTime");
                sanTime_pesEncMsg[index] +=  detailTime.get("pesEncMsgTime");
                sanTime_aeq[index] +=  detailTime.get("aeqTime");
                sanTime_bls[index] +=  detailTime.get("blsTime");
                begin = System.currentTimeMillis();
                detailTime =new HashMap<>();
                String retao1 = fsEdit.dec(pk, ctChg, sks,detailTime);
                end = System.currentTimeMillis();
                decryptTime[index] += end - begin;
                decryptTime_pesSig[index] +=  detailTime.get("pesVerifyTime");
                decryptTime_pesDecMsg[index] +=  detailTime.get("pesDecTime");
                decryptTime_aeq[index] +=  detailTime.get("aeqTime");
                decryptTime_bls[index] +=  detailTime.get("blsTime");
            }
        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    public void getAttrs(Integer eNum, Integer sNum) {
        List<String> encryptAttrsTmp = new ArrayList<>();
        String encryptPolicyTmp = "";
        for (int i = 0; i < eNum - 1; i++) {
            encryptAttrsTmp.add(String.valueOf(200 + i));
            encryptPolicyTmp += encryptAttrsTmp.get(i) + " and ";
        }
        encryptAttrsTmp.add(String.valueOf(200 + eNum - 1));
        encryptPolicyTmp += String.valueOf(200 + eNum - 1);

        List<String> signAttrTmp = new ArrayList<>();
        String signPolicyTmp = "";
        for (int i = 0; i < sNum - 1; i++) {
            signAttrTmp.add(String.valueOf(200 + i));
            signPolicyTmp += signAttrTmp.get(i) + " and ";

        }
        signAttrTmp.add(String.valueOf(200 + sNum - 1));
        signPolicyTmp += String.valueOf(200 + sNum - 1);

//        R.addAll(encryptAttrsTmp);
        R.addAll(signAttrTmp);
        S.addAll(signAttrTmp);
        if(signAttrTmp.size()>encryptAttrsTmp.size()){
            U.addAll(signAttrTmp);
        }else {
            U.addAll(encryptAttrsTmp);
        }


        signPolicy = signPolicyTmp;
        encryptPolicy = encryptPolicyTmp;
    }

    public void createRecord() {
        encryptKeyGenTime = new long[SIZE];
        encryptKeyGenTime_pes= new long[SIZE];
        encryptKeyGenTime_aeq= new long[SIZE];
        sanKeyGenTime = new long[SIZE];
        encryptTime = new long[SIZE];
        sanTime = new long[SIZE];
        decryptTime = new long[SIZE];
        sanKeySize = new long[SIZE];
        encryptKeySize = new long[SIZE];
        pubKeySize = new long[SIZE];
        encSize = new long[SIZE];

        encryptTime_pesSig= new long[SIZE];
        encryptTime_pesEnc= new long[SIZE];
        encryptTime_pesEncMsg= new long[SIZE];
        encryptTime_aeq= new long[SIZE];
        encryptTime_bls= new long[SIZE];

        decryptTime_pesSig= new long[SIZE];
        decryptTime_pesDecMsg= new long[SIZE];
        decryptTime_aeq= new long[SIZE];
        decryptTime_bls= new long[SIZE];

        sanTime_pesDec= new long[SIZE];
        sanTime_pesEnc= new long[SIZE];
        sanTime_pesEncMsg= new long[SIZE];
        sanTime_aeq= new long[SIZE];
        sanTime_bls= new long[SIZE];

        totalMsg = new ArrayList<>();
        totalMsgByte = new ArrayList<byte[]>();
        U = new ArrayList<String>();
        R = new ArrayList<String>();
        S = new ArrayList<String>();
    }

}


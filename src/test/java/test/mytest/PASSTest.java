package test.mytest;

import basic.PairingUtils;
import com.sun.deploy.util.StringUtils;
import it.unisa.dia.gas.jpbc.Pairing;
import it.unisa.dia.gas.plaf.jpbc.pairing.PairingFactory;
import junit.framework.TestCase;
import mytest.pass.*;
import mytest.pass.TOABS.TOABSPartSignature;

import java.io.FileOutputStream;
import java.io.OutputStream;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.util.*;

public class PASSTest extends TestCase {
    private static final String default_path = "benchmarks/mytest/PASS/";
    String CHARSET_NAME = "UTF-8";
    Integer SIZE = 30;

    long[] sigKeyGenTime = new long[SIZE];
    long[] sanKeyGenTime = new long[SIZE];
    long[] sigTime = new long[SIZE];
    long[] sigTime_eqs = new long[SIZE];
    long[] sigTime_bls = new long[SIZE];
    long[] sigTime_abePun31 = new long[SIZE];
    long[] sigTime_toabs = new long[SIZE];

    long[] sanTime = new long[SIZE];
    long[] sanTime_eqs = new long[SIZE];
    long[] sanTime_bls = new long[SIZE];
    long[] sanTime_abePun31 = new long[SIZE];
    long[] sanTime_toabs = new long[SIZE];

    long[] verifyTime = new long[SIZE];
    long[] verifyTime_toabs = new long[SIZE];
    long[] verifyTime_eqs = new long[SIZE];
    long[] verifyTime_bls = new long[SIZE];

    long[] sigKeySize = new long[SIZE];
    long[] sanKeySize = new long[SIZE];
    long[] sigSize = new long[SIZE];
    long[] sanSize = new long[SIZE];

    long[] punTime = new long[SIZE];
    Set<String> signAttr;
    Set<String> omigaStar;
    String[] sanAttr;
    String policys;

    List<String> totalMsg = new ArrayList<>();
    List<byte[]> totalMsgByte = new ArrayList<byte[]>();
    List<Integer> am;
    List<Integer> dm;
    Integer roundNum = 5;
    //test the attribute change
    public void testAttrChange() {
        Integer maxAttrNum = 12;
        am = new ArrayList<>(Arrays.asList(0, 1, 2));//允许修改的消息的下标
        dm = new ArrayList<>(Arrays.asList(0, 1));//修改的消息的下标
        Random random = new Random(1000);//指定种子数字
        for (int i = 0; i < 200; i++) {
            int tmp = random.nextInt(1000);
            totalMsgByte.add(String.valueOf(i + tmp).getBytes());
            totalMsg.add(String.valueOf(i + tmp));
        }

        for (int i = 4; i < maxAttrNum; i++) {
            one_type_attr(i-4,i, roundNum, 10,3);
            System.out.println("=========================  "+i+" ========================");
        }
        String fileName = default_path + "phone_PASS_attr.txt";
        writeResult(maxAttrNum-4,roundNum,fileName);
    }

    //test the L change
    public void testMsgNumChange() {
        am = new ArrayList<>(Arrays.asList(0, 1, 2));//允许修改的消息的下标
        dm = new ArrayList<>(Arrays.asList(0, 1));//修改的消息的下标
        Random random = new Random(1000);//指定种子数字
        for (int i = 0; i < 200; i++) {
            int tmp = random.nextInt(1000);
            totalMsgByte.add(String.valueOf(i + tmp).getBytes());
            totalMsg.add(String.valueOf(i + tmp));
        }

        for (int i = 0; i <=19; i++) {
            one_type_attr(i,5, roundNum, (i+1)*10,3);
            System.out.println("=========================  "+i+" ========================");
        }
        String fileName = default_path + "phone_PASS_msgNum.txt";
        writeResult(20,roundNum,fileName);
    }

    public void one_type_attr(int index, int attrNum, int roundNum,int msgLen,int d) {
        String pairingParameterPath = "params/a_160_512.properties";
//        String pairingParameterPath = "a.properties"; //非对称运行出错
        Pairing pairing = PairingFactory.getPairing(pairingParameterPath);
        getAttrs(attrNum);
        int[] nk=getNK(attrNum);
        Set<String> allAttr = new HashSet<>();
        //orignal message
        List<byte[]> msgByte = totalMsgByte.subList(0, msgLen);
        List<String> msg = totalMsg.subList(0, msgLen);
        String message = StringUtils.join(msg, ",");

        //changed message
        List<String> msgChg = msg;
        msgChg.set(0, String.valueOf(Integer.valueOf(msg.get(0)) - 5));
        msgChg.set(1, String.valueOf(Integer.valueOf(msg.get(1)) - 8));
        List<byte[]> msgByteChg = msgByte;
        msgByteChg.set(0, msgChg.get(0).getBytes());
        msgByteChg.set(1, msgChg.get(1).getBytes());
        String messageChg = StringUtils.join(msgChg, ",");

        Set<String> sanAttrSet = new HashSet<>();
        Collections.addAll(sanAttrSet, sanAttr);
        PASS pass = new PASS();

            try {
                PASSMasterPublicKey mpk = pass.setUp(pairing,msgLen,nk[0],nk[1],allAttr,d);
                for(int i=0;i<roundNum;i++){

                long begin = System.currentTimeMillis();
                PASSSignerPublicSecretKey signerKey = pass.signKGen(pairing,mpk,"signer1",signAttr);
                long end = System.currentTimeMillis();
                sigKeyGenTime[index] += end-begin;
                sigKeySize[index] += PairingUtils.SerCipherParameter(signerKey).length;
                begin = System.currentTimeMillis();
                PASSSanitizerPublicSecretKey sanitizerKey  = pass.sanKGen(pairing,mpk,"sanitizer1",sanAttr);
                end = System.currentTimeMillis();
                sanKeyGenTime[index] += end-begin;
                sanKeySize[index] += PairingUtils.SerCipherParameter(sanitizerKey).length;
                //签名消息
                TOABSPartSignature signOutSignature = pass.signOut(pairing,mpk,signerKey.getToabsUserPrivateKey(),signAttr,3,omigaStar);
                begin = System.currentTimeMillis();
                Map<String, Long> detailTime = new HashMap<>();
                PASSSignature signSignature = pass.sign(pairing,mpk,signerKey,signOutSignature,message,msgByte,am,policys,detailTime);
                end = System.currentTimeMillis();
                sigTime[index] +=  end-begin;
                sigTime_abePun31[index] += detailTime.get("abePun31Time");
                sigTime_toabs[index] += detailTime.get("toabsTime");
                sigTime_eqs[index] += detailTime.get("eqsTime");
                sigTime_bls[index] += detailTime.get("blsTime");

                sigSize[index]+=PairingUtils.SerCipherParameter(signSignature).length;
//                Boolean res = pass.verify(pairing,mpk,signerKey,sanitizerKey,signSignature,message,msgByte,detailTime);
                //净化消息1
                TOABSPartSignature sanOutSignature = pass.sanitizeOut(pairing,mpk,sanitizerKey.getToabsUserPrivateKey(),sanAttrSet,3,omigaStar);
                begin = System.currentTimeMillis();
                PASSSignature sanSignature = pass.sanitize(pairing,mpk,signerKey,sanitizerKey,signSignature,policys,dm,messageChg,msgByteChg,sanOutSignature,detailTime);
                end = System.currentTimeMillis();
                sanTime[index] += end-begin;
                sanTime_abePun31[index] += detailTime.get("abePun31ChgTime");
                sanTime_toabs[index] += detailTime.get("toabsChgTime");
                sanTime_eqs[index] += detailTime.get("eqsChgTime");
                sanTime_bls[index] += detailTime.get("blsChgTime");
                sanSize[index]+=PairingUtils.SerCipherParameter(sanSignature).length;
                begin = System.currentTimeMillis();
                Boolean res1 = pass.verify(pairing,mpk,signerKey,sanitizerKey,sanSignature,messageChg,msgByteChg,detailTime);
                end = System.currentTimeMillis();
                verifyTime[index] += end-begin;
                verifyTime_toabs[index] += detailTime.get("toabsVerifyTime");
                verifyTime_eqs[index] += detailTime.get("eqsVerifyTime");
                verifyTime_bls[index] += detailTime.get("blsVerifyTime");
                }
            }catch (Exception e){
                e.printStackTrace();
        }
    }


    public void writeResult(int num,int roundNum,String fileName){
        try {
            PrintWriter out;
            OutputStream os = new FileOutputStream(fileName);
            OutputStreamWriter osw = new OutputStreamWriter(os, CHARSET_NAME);
            out = new PrintWriter(osw, true);
            out.print("sigKeyGenTime : ");
            for (int i = 0; i < num; i++) {
                out = new PrintWriter(osw, true);
                out.print("\t" + sigKeyGenTime[i] / roundNum);
            }
            out.println();
            out.print("sanKeyGenTime : ");
            for (int i = 0; i <num; i++) {
                out = new PrintWriter(osw, true);
                out.print("\t" + sanKeyGenTime[i] / roundNum);
            }
            out.println();
            out.print("sigTime : ");
            for (int i = 0; i < num; i++) {
                out = new PrintWriter(osw, true);
                out.print("\t" + sigTime[i] / roundNum);
            }
            out.println();
            out.print("sanTime : ");
            for (int i = 0; i <num; i++) {
                out = new PrintWriter(osw, true);
                out.print("\t" + sanTime[i] / roundNum);
            }
            out.println();
            out.print("verifyTime : ");
            for (int i = 0; i < num; i++) {
                out = new PrintWriter(osw, true);
                out.print("\t" + verifyTime[i] / roundNum);
            }
            out.println();
            out.print(" sigKeySize : ");
            for (int i = 0; i < num; i++) {
                out = new PrintWriter(osw, true);
                out.print("\t" + sigKeySize[i] / roundNum);
            }
            out.println();
            out.print("sanKeySize : ");
            for (int i = 0; i < num; i++) {
                out = new PrintWriter(osw, true);
                out.print("\t" + sanKeySize[i] / roundNum);
            }
            out.println();
            out.print("sigSize : ");
            for (int i = 0; i < num; i++) {
                out = new PrintWriter(osw, true);
                out.print("\t" + sigSize[i] / roundNum);
            }
            out.println();
            out.print("sanSize : ");
            for (int i = 0; i < num; i++) {
                out = new PrintWriter(osw, true);
                out.print("\t" + sanSize[i] / roundNum);
            }
            out.println();
        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    public void getAttrs(Integer num) {
        Set<String> signAttrTmp = new HashSet<>();
        Set<String> omigaStarTmp = new HashSet<>();
        String[] sanAttrsTmp = new String[num];
        String policy = "";
        for (int i = 0; i < num - 1; i++) {
            sanAttrsTmp[i] = String.valueOf(200 + i);
            signAttrTmp.add(String.valueOf(200 + i));
            omigaStarTmp.add(String.valueOf(200 + i));
            policy += sanAttrsTmp[i] + " and ";
        }
        sanAttrsTmp[num - 1] = String.valueOf(200 + num);
        signAttrTmp.add(String.valueOf(200 + num - 1));

        omigaStarTmp.add(String.valueOf(200 + num - 1));
        omigaStarTmp.add(String.valueOf(200 + num));
        omigaStarTmp.add(String.valueOf(200 + num +1));

        policy += sanAttrsTmp[num - 1];
        signAttr = signAttrTmp;
        sanAttr = sanAttrsTmp;
        policys = policy;
        omigaStar = omigaStarTmp;
    }

    public int[] getNK(int attrNum) {
        double pr = 0.001;
        int n = attrNum;
        double L = -1 * (n * Math.log(pr)) / Math.pow(Math.log(2), 2);
        double K = Math.ceil((L * Math.log(2) / n));
        int[] res = new int[2];
        res[0] = (int) Math.round(L);
        res[1] = (int) K;
        return res;
    }
}

package test.mytest;

import basic.PairingUtils;
import com.sun.deploy.util.StringUtils;
import it.unisa.dia.gas.jpbc.Pairing;
import it.unisa.dia.gas.plaf.jpbc.pairing.PairingFactory;
import junit.framework.TestCase;
import fceds.FCEDS.*;
import java.io.FileOutputStream;
import java.io.OutputStream;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Random;

public class TDSCweakTest  extends TestCase {
    private static final String default_path = "benchmarks/mytest/TDSC/";
    String CHARSET_NAME = "UTF-8";
    Integer SIZE = 30;

    long[] sigKeyGenTime = new long[SIZE];
    long[] sanKeyGenTime = new long[SIZE];
    long[] sigTime = new long[SIZE];
    long[] sanTime = new long[SIZE];
    long[] verifyTime = new long[SIZE];

    long[] sigKeySize = new long[SIZE];
    long[] sanKeySize = new long[SIZE];
    long[] sigSize = new long[SIZE];
    long[] sanSize = new long[SIZE];

    String[] signAttr;
    String[] sanAttr;
    String policys;
    String[] absPolicy;

    List<String> totalMsg = new ArrayList<>();
    List<byte[]> totalMsgByte = new ArrayList<byte[]>();
    List<Integer> am;
    List<Integer> dm;
    Integer roundNum = 5;
    //test the attribute change
    public void testAttrChange() {
        Integer maxAttrNum = 21;
        am = new ArrayList<>(Arrays.asList(0, 1, 2));//允许修改的消息的下标
        dm = new ArrayList<>(Arrays.asList(0, 1));//修改的消息的下标
        Random random = new Random(1000);//指定种子数字
        for (int i = 0; i < 50; i++) {
            int tmp = random.nextInt(1000);
            totalMsgByte.add(String.valueOf(i + tmp).getBytes());
            totalMsg.add(String.valueOf(i + tmp));
        }

        for (int i = 0; i < 3; i++) {
            one_type_attr(i , 20, roundNum, 10);
            System.out.println("=========================  "+i+" ========================");
        }

        String fileName = default_path + "TDSCweak_attr.txt";
        writeResult(3,roundNum,fileName);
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
        for (int i = 0; i <= 19; i++) {
            one_type_attr(i, 5, roundNum, (i+1) * 10);
            System.out.println("=========================  "+i+" ========================");

        }
        String fileName = default_path + "TDSC_msgNum.txt";
        writeResult(20,roundNum,fileName);
    }

    private void one_type_L(int index,Integer L, Integer roundNum) {
        String pairingParameterPath = "a.properties";
        Pairing pairing = PairingFactory.getPairing(pairingParameterPath);
        //原始消息
        List<byte[]> msgByte = totalMsgByte.subList(0, L);
        List<String> msg = totalMsg.subList(0, L);
        String message = StringUtils.join(msg, ",");
        //更改消息
        List<String> msgChg = msg;
        msgChg.set(0, String.valueOf(Integer.valueOf(msg.get(0)) - 5));
        msgChg.set(1, String.valueOf(Integer.valueOf(msg.get(1)) - 8));
        List<byte[]> msgByteChg = msgByte;
        msgByteChg.set(0, msgChg.get(0).getBytes());
        msgByteChg.set(1, msgChg.get(1).getBytes());
        String messageChg = StringUtils.join(msgChg, ",");
        TDSC tdsc = new TDSC(pairing);
        try {
            tdsc.setup(pairing,L);
            for (int k = 0; k < roundNum; k++) {
                tdsc.setup(pairing, L);
                long begin = System.currentTimeMillis();
                DWPublicSecretKey dwPublicSecretKey = tdsc.kGenDW(pairing, tdsc.mpk, tdsc.msk, signAttr, "dw1");
                long end = System.currentTimeMillis();
                sigKeyGenTime[index] += end - begin;
                sigKeySize[index] += PairingUtils.SerCipherParameter(dwPublicSecretKey).length;
                begin = System.currentTimeMillis();
                AUAttrSecretKey auAttrSecretKey = tdsc.kGenAU(pairing, tdsc.mpk, tdsc.msk, sanAttr, "au1");
                end = System.currentTimeMillis();
                sanKeyGenTime[index] += end - begin;
                sanKeySize[index] += PairingUtils.SerCipherParameter(auAttrSecretKey).length;

                begin = System.currentTimeMillis();
                TDSCSignature tdscSignature = tdsc.sign(pairing,tdsc.mpk, message, msgByte, policys,absPolicy, dwPublicSecretKey, am);
                end = System.currentTimeMillis();
                sigTime[index] += end - begin;
                sigSize[index] += PairingUtils.SerCipherParameter(tdscSignature).length;

                begin = System.currentTimeMillis();
                TDSCSignature tdscSignatureChg = tdsc.signChg(pairing,tdsc.mpk, dwPublicSecretKey, messageChg, msgByteChg, policys,absPolicy, tdscSignature, dm, auAttrSecretKey);
                end = System.currentTimeMillis();
                sanTime[index] += end - begin;
                sigSize[index] += PairingUtils.SerCipherParameter(tdscSignatureChg).length;

                begin = System.currentTimeMillis();
                tdsc.verify(pairing,tdsc.mpk, dwPublicSecretKey, policys,absPolicy, tdscSignatureChg.getMessage(), tdscSignatureChg, auAttrSecretKey.getABS_AskaID_SAU());
                end = System.currentTimeMillis();
                verifyTime[index] += end - begin;
            }

        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    public void one_type_attr(int index, int attrNum, int roundNum, int msgLen) {
        String pairingParameterPath = "params/a_160_512.properties";
//        String pairingParameterPath = "a.properties";

        Pairing pairing = PairingFactory.getPairing(pairingParameterPath);
        getAttrs(attrNum);
        //原始消息
        List<byte[]> msgByte = totalMsgByte.subList(0, msgLen);
        List<String> msg = totalMsg.subList(0, msgLen);
        String message = StringUtils.join(msg, ",");

        //更改消息
        List<String> msgChg = msg;
        msgChg.set(0, String.valueOf(Integer.valueOf(msg.get(0)) - 5));
        msgChg.set(1, String.valueOf(Integer.valueOf(msg.get(1)) - 8));
        List<byte[]> msgByteChg = msgByte;
        msgByteChg.set(0, msgChg.get(0).getBytes());
        msgByteChg.set(1, msgChg.get(1).getBytes());
        String messageChg = StringUtils.join(msgChg, ",");
        TDSCweak tdsc = new TDSCweak(pairing);
        tdsc.setup(pairing, msgLen);
        try {
            for (int k = 0; k < roundNum; k++) {
                long begin = System.currentTimeMillis();
                DWPublicSecretKey dwPublicSecretKey = tdsc.kGenDW(pairing, tdsc.mpk, tdsc.msk, signAttr, "dw1");
                long end = System.currentTimeMillis();
                sigKeyGenTime[index] += end - begin;
                sigKeySize[index] += PairingUtils.SerCipherParameter(dwPublicSecretKey).length;
                begin = System.currentTimeMillis();
                AUAttrSecretKey auAttrSecretKey = tdsc.kGenAU(pairing, tdsc.mpk, tdsc.msk, sanAttr, "au1");
                end = System.currentTimeMillis();
                sanKeyGenTime[index] += end - begin;
                sanKeySize[index] += PairingUtils.SerCipherParameter(auAttrSecretKey).length;
                begin = System.currentTimeMillis();
                TDSCSignature tdscSignature = tdsc.sign(pairing, tdsc.mpk, message, msgByte, policys, absPolicy, dwPublicSecretKey, am);
                end = System.currentTimeMillis();
                sigTime[index] += end - begin;
                sigSize[index] += PairingUtils.SerCipherParameter(tdscSignature).length;

                begin = System.currentTimeMillis();
                TDSCSignature tdscSignatureChg = tdsc.signChg(pairing, tdsc.mpk, dwPublicSecretKey, messageChg, msgByteChg, policys, absPolicy, tdscSignature, dm, auAttrSecretKey);
                end = System.currentTimeMillis();
//                System.out.println("signChg时间：" + String.valueOf(end - begin) + "ms");
                sanTime[index] += end - begin;
                sanSize[index] += PairingUtils.SerCipherParameter(tdscSignatureChg).length;

                begin = System.currentTimeMillis();
                tdsc.verify(pairing, tdsc.mpk, dwPublicSecretKey, policys, absPolicy, tdscSignatureChg.getMessage(), tdscSignatureChg, auAttrSecretKey.getABS_AskaID_SAU());
                end = System.currentTimeMillis();
//                System.out.println("verify时间：" + String.valueOf(end - begin) + "ms");
                verifyTime[index] += end - begin;
            }


        } catch (Exception e) {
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
            for (int i = 0; i < num; i++) {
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
            for (int i = 0; i < num; i++) {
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
            for (int i = 0; i < num ; i++) {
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
        String[] signAttrTmp = new String[num];
        String[] sanAttrsTmp = new String[num];
        String[] absPolicyTmp = new String[num + 1];
        String policy = "";
        for (int i = 0; i < num - 2 ; i++) {
            sanAttrsTmp[i] = String.valueOf(200 + i);
            signAttrTmp[i] = String.valueOf(200 + i);
            absPolicyTmp[i] = String.valueOf(200 + i);
            policy += sanAttrsTmp[i] + " and ";
        }
        sanAttrsTmp[num - 2] = String.valueOf(200 + num - 2);
        signAttrTmp[num - 2] = String.valueOf(200 + num - 2);
        signAttrTmp[num - 1] = String.valueOf(200 + num - 1);
        sanAttrsTmp[num - 1] = String.valueOf(200 + num);

        absPolicyTmp[num - 2] = String.valueOf(200 + num - 2);
        absPolicyTmp[num - 1] = String.valueOf(200 + num - 1);
        absPolicyTmp[num] = String.valueOf(200 + num);
        policy += signAttrTmp[num - 2];
        signAttr = signAttrTmp;
        sanAttr = sanAttrsTmp;
        policys = policy;
        absPolicy = absPolicyTmp;
    }

}

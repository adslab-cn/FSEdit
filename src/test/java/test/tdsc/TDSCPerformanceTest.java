package test.tdsc;

import com.sun.deploy.util.StringUtils;
import it.unisa.dia.gas.jpbc.Pairing;
import it.unisa.dia.gas.plaf.jpbc.pairing.PairingFactory;
import junit.framework.TestCase;
import org.junit.Test;
import fceds.FCEDS.AUAttrSecretKey;
import fceds.FCEDS.DWPublicSecretKey;
import fceds.FCEDS.TDSC;
import fceds.FCEDS.TDSCSignature;

import java.io.FileOutputStream;
import java.io.OutputStream;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.util.*;

public class TDSCPerformanceTest extends TestCase {
    String[] dwAttr = {"1", "3", "4", "7"};
    String[] auAttr = {"1", "3", "5", "7"};
    String policy = "1 and 3 and 7";//ABE的policy
    TDSC tdsc;
    List<Integer> am;
    List<Integer> dm;
    List<String> totalMsg = new ArrayList<>();
    List<byte[]> totalMsgByte = new ArrayList<byte[]>();

    float[] signTime = new float[200];
    float[] sanTime = new float[200];
    float[] verifyTime = new float[200];
    int num = 0;
    private PrintWriter out;
    String filename = "src/test/java/test/tdsc/tdsc.txt";
    String CHARSET_NAME = "UTF-8";

    @Test
    public void testP_1() {
        String filename = "src/test/java/test/tdsc/tdsc-200.txt";
        String pairingParameterPath = "a.properties";
        Pairing pairing = PairingFactory.getPairing(pairingParameterPath);
        tdsc = new TDSC(pairing);
        am = new ArrayList<>(Arrays.asList(0, 1, 2));//允许修改的消息的下标
        dm = new ArrayList<>(Arrays.asList(0, 1));//修改的消息的下标
        Random random = new Random(1000);//指定种子数字
        for (int i = 0; i < 200; i++) {
            int tmp = random.nextInt(1000);
            totalMsgByte.add(String.valueOf(i + tmp).getBytes());
            totalMsg.add(String.valueOf(i + tmp));
        }
        run_one_round_1(pairing,5, 200);

        try {
            OutputStream os = new FileOutputStream(filename);
            OutputStreamWriter osw = new OutputStreamWriter(os, CHARSET_NAME);
            out = new PrintWriter(osw, true);
            out.print("sign : ");
            for (int i = 0; i < 200; i++) {
                out = new PrintWriter(osw, true);
                out.print("\t" + signTime[i]);
            }
            out.println();
            out.print("san : ");
            for (int i = 0; i < 200; i++) {
                out = new PrintWriter(osw, true);
                out.print("\t" + sanTime[i]);
            }
            out.println();
            out.print("verify : ");
            for (int i = 0; i < 200; i++) {
                out = new PrintWriter(osw, true);
                out.print("\t" + verifyTime[i] );
            }
            out.println();

        } catch (Exception e) {
            e.printStackTrace();
        }

    }

    /**
     * 时间随消息块的变化
     */

    @Test
    public void testP() {
        String pairingParameterPath = "a.properties";
        Pairing pairing = PairingFactory.getPairing(pairingParameterPath);
        tdsc = new TDSC(pairing);
        am = new ArrayList<>(Arrays.asList(0, 1, 2));//允许修改的消息的下标
        dm = new ArrayList<>(Arrays.asList(0, 1));//修改的消息的下标
        Random random = new Random(1000);//指定种子数字
        for (int i = 0; i < 200; i++) {
            int tmp = random.nextInt(1000);
            totalMsgByte.add(String.valueOf(i + tmp).getBytes());
            totalMsg.add(String.valueOf(i + tmp));
        }
        Integer roundNum = 3;
        for (int i = 1; i <= 20; i++) {
            run_one_round(pairing,i * 10, roundNum);
        }
        try {
            OutputStream os = new FileOutputStream(filename);
            OutputStreamWriter osw = new OutputStreamWriter(os, CHARSET_NAME);
            out = new PrintWriter(osw, true);
            out.print("sign : ");
            for (int i = 0; i < 20; i++) {
                out = new PrintWriter(osw, true);
                out.print("\t" + signTime[i] / roundNum);
            }
            out.println();
            out.print("san : ");
            for (int i = 0; i < 20; i++) {
                out = new PrintWriter(osw, true);
                out.print("\t" + sanTime[i] / roundNum);
            }
            out.println();
            out.print("verify : ");
            for (int i = 0; i < 20; i++) {
                out = new PrintWriter(osw, true);
                out.print("\t" + verifyTime[i] / roundNum);
            }
            out.println();

        } catch (Exception e) {
            e.printStackTrace();
        }

    }


    private void run_one_round(Pairing pairing,Integer L, Integer roundNum) {
        try {
            tdsc.setup(pairing,L);
            DWPublicSecretKey dwPublicSecretKey = tdsc.kGenDW(pairing,tdsc.mpk, tdsc.msk, dwAttr, "dw1");
            AUAttrSecretKey auAttrSecretKey = tdsc.kGenAU(pairing,tdsc.mpk, tdsc.msk, auAttr, "au1");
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
            String[] absPolicy = {"1", "3", "5", "7", "9"};
            for (int k = 0; k < roundNum; k++) {
                long begin = System.currentTimeMillis();
                TDSCSignature tdscSignature = tdsc.sign(pairing,tdsc.mpk, message, msgByte, policy,absPolicy, dwPublicSecretKey, am);
                long end = System.currentTimeMillis();
//                System.out.println("sign时间：" + String.valueOf(end - begin) + "ms");
                signTime[num] += end - begin;

                begin = System.currentTimeMillis();
                TDSCSignature tdscSignatureChg = tdsc.signChg(pairing,tdsc.mpk, dwPublicSecretKey, messageChg, msgByteChg, policy,absPolicy, tdscSignature, dm, auAttrSecretKey);
                end = System.currentTimeMillis();
//                System.out.println("signChg时间：" + String.valueOf(end - begin) + "ms");
                sanTime[num] += end - begin;

                begin = System.currentTimeMillis();
                tdsc.verify(pairing,tdsc.mpk, dwPublicSecretKey, policy,absPolicy, tdscSignatureChg.getMessage(), tdscSignatureChg, auAttrSecretKey.getABS_AskaID_SAU());
                end = System.currentTimeMillis();
//                System.out.println("verify时间：" + String.valueOf(end - begin) + "ms");
                verifyTime[num] += end - begin;
            }
            num++;
            System.out.println("num：" + num);
        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    private void run_one_round_1(Pairing pairing,Integer L, Integer roundNum) {
        try {
            tdsc.setup(pairing,L);
            DWPublicSecretKey dwPublicSecretKey = tdsc.kGenDW(pairing,tdsc.mpk, tdsc.msk, dwAttr, "dw1");
            AUAttrSecretKey auAttrSecretKey = tdsc.kGenAU(pairing,tdsc.mpk, tdsc.msk, auAttr, "au1");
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
            String[] absPolicy = {"1", "3", "5", "7", "9"};
            long begin = System.currentTimeMillis();
            TDSCSignature tdscSignature = null;
            for (int k = 0; k < roundNum; k++) {
                tdscSignature = tdsc.sign(pairing,tdsc.mpk, message, msgByte, policy,absPolicy, dwPublicSecretKey, am);
                long end = System.currentTimeMillis();
                System.out.println("sign时间：" + String.valueOf(end - begin) + "ms");
                signTime[k] += end - begin;
                System.out.println("num：" + k);
            }
            begin = System.currentTimeMillis();
            TDSCSignature tdscSignatureChg = null;
            for (int k = 0; k < roundNum; k++) {
                tdscSignatureChg = tdsc.signChg(pairing,tdsc.mpk, dwPublicSecretKey, messageChg, msgByteChg, policy,absPolicy, tdscSignature, dm, auAttrSecretKey);
                long end = System.currentTimeMillis();
                System.out.println("signChg时间：" + String.valueOf(end - begin) + "ms");
                sanTime[k] += end - begin;
                System.out.println("num：" + k);
            }
            begin = System.currentTimeMillis();
            for (int k = 0; k < roundNum; k++) {
                tdsc.verify(pairing,tdsc.mpk, dwPublicSecretKey, policy,absPolicy, tdscSignatureChg.getMessage(), tdscSignatureChg, auAttrSecretKey.getABS_AskaID_SAU());
                long end = System.currentTimeMillis();
                System.out.println("verify时间：" + String.valueOf(end - begin) + "ms");
                verifyTime[k] += end - begin;
                System.out.println("num：" + k);
            }
        } catch (Exception e) {
            e.printStackTrace();
        }
    }


}

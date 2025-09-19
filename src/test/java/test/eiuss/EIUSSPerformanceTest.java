package test.eiuss;

import iuss.IUSS.*;
import it.unisa.dia.gas.jpbc.Pairing;
import it.unisa.dia.gas.plaf.jpbc.pairing.PairingFactory;
import junit.framework.TestCase;
import org.junit.Test;

import java.io.FileOutputStream;
import java.io.OutputStream;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.util.*;

public class EIUSSPerformanceTest extends TestCase {

    private PrintWriter out;
    String filename = "src/test/java/test/eiuss/eiuss.txt";
    String CHARSET_NAME = "UTF-8";
    EIUSS eiuss;
    EIUSSPublicParam pp;
    List<Integer> am;
    List<Integer> dm;
    List<String> totalMsg = new ArrayList<>();
    List<byte[]> totalMsgByte = new ArrayList<byte[]>();
    long[] signTime = new long[200];
    long[] sanTime = new long[200];
    long[] verifyTime = new long[200];
    int num = 0;

    /**
     * 签名的数量为签名数量
     */
    @Test
    public void testP1() {
        String filename = "src/test/java/test/eiuss/eiuss-200.txt";
        String pairingParameterPath = "a.properties";
        Pairing pairing = PairingFactory.getPairing(pairingParameterPath);
        eiuss = new EIUSS(pairing);
        pp = eiuss.pp;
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
                out.print("\t" + verifyTime[i]);
            }
            out.println();
        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    /**
     * 签名的数量为L
     */
    @Test
    public void testP() {
        String pairingParameterPath = "a.properties";
        Pairing pairing = PairingFactory.getPairing(pairingParameterPath);
        eiuss = new EIUSS(pairing);
        pp = eiuss.pp;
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

        EIUSSSignerKey eiussSignerKey = eiuss.kGens(pairing,L);
        EIUSSSanitizerKey eiussSanitizerKey = eiuss.kGenz(pairing);
        //原始消息
        List<byte[]> msgByte = totalMsgByte.subList(0, L);
        List<String> msg = totalMsg.subList(0, L);
//        String message = StringUtils.join(msg, ",");

        //更改消息
        List<String> msgChg = msg;
        msgChg.set(0, String.valueOf(Integer.valueOf(msg.get(0)) - 5));
        msgChg.set(1, String.valueOf(Integer.valueOf(msg.get(1)) - 8));
//        String messageChg = StringUtils.join(msgChg, ",");
        List<byte[]> msgByteChg = msgByte;
        msgByteChg.set(0, msgChg.get(0).getBytes());
        msgByteChg.set(1, msgChg.get(1).getBytes());

        for (int k = 0; k < roundNum; k++) {
            long begin = System.currentTimeMillis();
            Map<String, Long> detailTime = new HashMap<>();
            EIUSSSignature1 eiussSignature1 = eiuss.sign(pairing,pp, eiussSignerKey, eiussSanitizerKey, msgByte, am,detailTime);
            long end = System.currentTimeMillis();
//            System.out.println("签名时间：" + String.valueOf(end - begin) + "ms");
            signTime[num] += end - begin;

            begin = System.currentTimeMillis();
            EIUSSSignature1 eiussSignatureSan1 = eiuss.san(pairing,pp, eiussSignerKey, eiussSanitizerKey, eiussSignature1, msgByteChg, dm,detailTime);
            end = System.currentTimeMillis();
//            System.out.println("净化时间：" + String.valueOf(end - begin) + "ms");
            sanTime[num] += end - begin;

            begin = System.currentTimeMillis();
            Boolean re3 = eiuss.verify(pairing,pp, eiussSignerKey, eiussSanitizerKey, eiussSignatureSan1, msgByteChg,detailTime);
            end = System.currentTimeMillis();
//            System.out.println("验证时间：" + String.valueOf(end - begin) + "ms");
            verifyTime[num] += end - begin;
        }
        num++;
        System.out.println("num：" + num);
    }

    private void run_one_round_1(Pairing pairing,Integer L, Integer roundNum) {
        EIUSSSignerKey eiussSignerKey = eiuss.kGens(pairing,L);
        EIUSSSanitizerKey eiussSanitizerKey = eiuss.kGenz(pairing);
        //原始消息
        List<byte[]> msgByte = totalMsgByte.subList(0, L);
        List<String> msg = totalMsg.subList(0, L);
//        String message = StringUtils.join(msg, ",");

        //更改消息
        List<String> msgChg = msg;
        msgChg.set(0, String.valueOf(Integer.valueOf(msg.get(0)) - 5));
        msgChg.set(1, String.valueOf(Integer.valueOf(msg.get(1)) - 8));
//        String messageChg = StringUtils.join(msgChg, ",");
        List<byte[]> msgByteChg = msgByte;
        msgByteChg.set(0, msgChg.get(0).getBytes());
        msgByteChg.set(1, msgChg.get(1).getBytes());

        long begin = System.currentTimeMillis();
        EIUSSSignature1 eiussSignature1 = null;
        for (int k = 0; k < roundNum; k++) {
            Map<String, Long> detailTime = new HashMap<>();
            eiussSignature1 = eiuss.sign(pairing,pp, eiussSignerKey, eiussSanitizerKey, msgByte, am,detailTime);
            long end = System.currentTimeMillis();
            System.out.println("签名时间：" + String.valueOf(end - begin) + "ms");
            signTime[k] += end - begin;
            System.out.println("num：" + k);
        }
        begin = System.currentTimeMillis();
        EIUSSSignature1 eiussSignatureSan1 = null;
        for (int k = 0; k < roundNum; k++) {
            Map<String, Long> detailTime = new HashMap<>();
            eiussSignatureSan1 = eiuss.san(pairing,pp, eiussSignerKey, eiussSanitizerKey, eiussSignature1, msgByteChg, dm,detailTime);
            long end = System.currentTimeMillis();
            System.out.println("净化时间：" + String.valueOf(end - begin) + "ms");
            sanTime[k] += end - begin;
            System.out.println("num：" + k);
        }
        begin = System.currentTimeMillis();
        for (int k = 0; k < roundNum; k++ ){
            Map<String, Long> detailTime = new HashMap<>();
            Boolean re3 = eiuss.verify(pairing,pp, eiussSignerKey, eiussSanitizerKey, eiussSignatureSan1, msgByteChg,detailTime);
            long  end = System.currentTimeMillis();
            System.out.println("验证时间：" + String.valueOf(end - begin) + "ms");
            verifyTime[k] += end - begin;
            System.out.println("num：" + k);
        }
    }
}

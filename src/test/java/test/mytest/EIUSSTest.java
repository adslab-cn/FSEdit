package test.mytest;

import basic.PairingUtils;
import com.sun.deploy.util.StringUtils;
import iuss.IUSS.*;
import it.unisa.dia.gas.jpbc.Pairing;
import it.unisa.dia.gas.plaf.jpbc.pairing.PairingFactory;
import junit.framework.TestCase;

import java.io.FileOutputStream;
import java.io.OutputStream;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.util.*;

public class EIUSSTest extends TestCase {
    private static final String default_path = "benchmarks/mytest/EIUSS/";
    String CHARSET_NAME = "UTF-8";
    Integer SIZE = 30;

    long[] sigKeyGenTime = new long[SIZE];
    long[] sanKeyGenTime = new long[SIZE];
    long[] sigTime = new long[SIZE];
    long[] sigTime_eqs = new long[SIZE];
    long[] sigTime_bls = new long[SIZE];
    long[] sigTime_pke = new long[SIZE];
    long[] sigTime_vrs = new long[SIZE];

    long[] sanTime = new long[SIZE];
    long[] sanTime_eqs = new long[SIZE];
    long[] sanTime_bls = new long[SIZE];
    long[] sanTime_pke = new long[SIZE];
    long[] sanTime_vrs = new long[SIZE];
    long[] sanTime_pkeDec = new long[SIZE];

    long[] verifyTime = new long[SIZE];
    long[] verifyTime_vrs = new long[SIZE];
    long[] verifyTime_eqs = new long[SIZE];
    long[] verifyTime_bls = new long[SIZE];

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
            one_type_attr(i - 4, i, roundNum, 10);
            System.out.println("=========================  "+i+" ========================");
        }
        String fileName = default_path + "phone_EIUSS_attr.txt";
        writeResult(maxAttrNum-4,roundNum,fileName);
    }

    public void testMsgNumChange() {
        am = new ArrayList<>(Arrays.asList(0, 1, 2));//允许修改的消息的下标
        dm = new ArrayList<>(Arrays.asList(0, 1));//修改的消息的下标
        Random random = new Random(1000);//指定种子数字
        for (int i = 0; i < 201; i++) {
            int tmp = random.nextInt(1000);
            totalMsgByte.add(String.valueOf(i + tmp).getBytes());
            totalMsg.add(String.valueOf(i + tmp));
        }
        Integer attrNum = 5;
        for (int i = 0; i <=19; i++) {
            one_type_attr(i, attrNum, roundNum, (i+1)*10);
            System.out.println("=========================  "+i+" ========================");
        }
        String fileName = default_path + "phone_EIUSS_msgNum.txt";
        writeResult(20,roundNum,fileName);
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
            //sigTime
            out.println();
            out.print("sigTime : ");
            for (int i = 0; i < num; i++) {
                out = new PrintWriter(osw, true);
                out.print("\t" + sigTime[i] / roundNum);
            }
            out.println();
            out.print("sigTime_vrs : ");
            for (int i = 0; i < num; i++) {
                out = new PrintWriter(osw, true);
                out.print("\t" + sigTime_vrs[i] / roundNum);
            }
            out.println();
            out.print("sigTime_pke : ");
            for (int i = 0; i < num; i++) {
                out = new PrintWriter(osw, true);
                out.print("\t" + sigTime_pke[i] / roundNum);
            }
            out.println();
            out.print("sigTime_eqs : ");
            for (int i = 0; i < num; i++) {
                out = new PrintWriter(osw, true);
                out.print("\t" + sigTime_eqs[i] / roundNum);
            }
            out.println();
            out.print("sigTime_bls : ");
            for (int i = 0; i < num; i++) {
                out = new PrintWriter(osw, true);
                out.print("\t" + sigTime_bls[i] / roundNum);
            }
            //sanTime
            out.println();
            out.print("sanTime : ");
            for (int i = 0; i <num; i++) {
                out = new PrintWriter(osw, true);
                out.print("\t" + sanTime[i] / roundNum);
            }
            out.println();
            out.print("sanTime_pkeDec : ");
            for (int i = 0; i < num; i++) {
                out = new PrintWriter(osw, true);
                out.print("\t" + sanTime_pkeDec[i] / roundNum);
            }
            out.println();
            out.print("sanTime_vrs : ");
            for (int i = 0; i < num; i++) {
                out = new PrintWriter(osw, true);
                out.print("\t" + sanTime_vrs[i] / roundNum);
            }
            out.println();
            out.print("sanTime_pke : ");
            for (int i = 0; i < num; i++) {
                out = new PrintWriter(osw, true);
                out.print("\t" + sanTime_pke[i] / roundNum);
            }
            out.println();
            out.print("sanTime_eqs : ");
            for (int i = 0; i < num; i++) {
                out = new PrintWriter(osw, true);
                out.print("\t" + sanTime_eqs[i] / roundNum);
            }
            out.println();
            out.print("sanTime_bls : ");
            for (int i = 0; i < num; i++) {
                out = new PrintWriter(osw, true);
                out.print("\t" + sanTime_bls[i] / roundNum);
            }
            //verify
            out.println();
            out.print("verifyTime : ");
            for (int i = 0; i < num; i++) {
                out = new PrintWriter(osw, true);
                out.print("\t" + verifyTime[i] / roundNum);
            }
            out.println();
            out.print("verifyTime_vrs : ");
            for (int i = 0; i < num; i++) {
                out = new PrintWriter(osw, true);
                out.print("\t" + verifyTime_vrs[i] / roundNum);
            }
            out.println();
            out.print("verifyTime_eqs : ");
            for (int i = 0; i < num; i++) {
                out = new PrintWriter(osw, true);
                out.print("\t" + verifyTime_eqs[i] / roundNum);
            }
            out.println();
            out.print("verifyTime_bls : ");
            for (int i = 0; i < num; i++) {
                out = new PrintWriter(osw, true);
                out.print("\t" + verifyTime_bls[i] / roundNum);
            }
            //size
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

    public void one_type_attr(int index, int attrNum, int roundNum, int L) {
//        String pairingParameterPath = "a.properties";
        String pairingParameterPath = "params/a_160_512.properties";
        Pairing pairing = PairingFactory.getPairing(pairingParameterPath);
        getAttrs(attrNum);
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
        EIUSS eiuss = new EIUSS(pairing);
        EIUSSPublicParam pp= eiuss.pp;
        try {
            for (int k = 0; k < roundNum; k++) {
                long begin = System.currentTimeMillis();
                EIUSSSignerKey eiussSignerKey = eiuss.kGens(pairing, L);
                long end = System.currentTimeMillis();
                sigKeyGenTime[index] += end - begin;
                sigKeySize[index] += PairingUtils.SerCipherParameter(eiussSignerKey).length;
                begin = System.currentTimeMillis();
                EIUSSSanitizerKey eiussSanitizerKey = eiuss.kGenz(pairing);
                end = System.currentTimeMillis();
                sanKeyGenTime[index] += end-begin;
                sanKeySize[index] += PairingUtils.SerCipherParameter(eiussSanitizerKey).length;
                Map<String, Long> detailTime = new HashMap<>();
                begin = System.currentTimeMillis();
                EIUSSSignature1 eiussSignature1 = eiuss.sign(pairing, pp, eiussSignerKey, eiussSanitizerKey, msgByte, am,detailTime);
                end = System.currentTimeMillis();
                sigTime[index] +=  end-begin;
                sigTime_pke[index] += detailTime.get("pkeTime");
                sigTime_vrs[index] += detailTime.get("vrsTime");
                sigTime_eqs[index] += detailTime.get("eqsTime");
                sigTime_bls[index] += detailTime.get("blsTime");
                sigSize[index]+=PairingUtils.SerCipherParameter(eiussSignature1).length;

                begin = System.currentTimeMillis();
                EIUSSSignature1 eiussSignatureSan1 = eiuss.san(pairing, pp, eiussSignerKey, eiussSanitizerKey, eiussSignature1, msgByteChg, dm,detailTime);
                end = System.currentTimeMillis();
                sanTime[index] += end-begin;

                sanTime_pke[index] += detailTime.get("pkeChgTime");
                sanTime_vrs[index] += detailTime.get("vrsChgTime");
                sanTime_eqs[index] += detailTime.get("eqsChgTime");
                sanTime_bls[index] += detailTime.get("blsChgTime");
                sanTime_pkeDec[index] += detailTime.get("pkeDecTime");
                sanSize[index]+=PairingUtils.SerCipherParameter(eiussSignatureSan1).length;

                begin = System.currentTimeMillis();
                Boolean re3 = eiuss.verify(pairing, pp, eiussSignerKey, eiussSanitizerKey, eiussSignatureSan1, msgByteChg,detailTime);
                end = System.currentTimeMillis();
                verifyTime[index] += end - begin;
                verifyTime_vrs[index] += detailTime.get("vrsVerifyTime");
                verifyTime_eqs[index] += detailTime.get("eqsVerifyTime");
                verifyTime_bls[index] += detailTime.get("blsVerifyTime");
            }

        } catch (Exception e) {
            e.printStackTrace();
        }

    }

    public void getAttrs(Integer num){
        String[] signAttrTmp = new String[num];
        String[] sanAttrsTmp = new String[num];
        String[] absPolicyTmp = new String[num + 1];
        String policy = "";
        for (int i = 0; i < num - 2; i++) {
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


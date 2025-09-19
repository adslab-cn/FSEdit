package iuss.IUSS;


import iuss.vrs.EVeRSignature;
import it.unisa.dia.gas.jpbc.Pairing;
import it.unisa.dia.gas.plaf.jpbc.pairing.PairingFactory;

import java.util.*;

public class EIUSSMain {
    public static void  main(String[] args){
        long begin = System.currentTimeMillis();
//        Pairing curveParams = PairingFactory.getPairing("a.properties");
        Pairing curveParams = PairingFactory.getPairing("params/a_160_512.properties");
        EIUSS eiuss = new EIUSS(curveParams);
        EIUSSPublicParam pp = eiuss.pp;
        long end = System.currentTimeMillis();
        System.out.println("setup时间："+String.valueOf(end-begin)+"ms");
        begin = System.currentTimeMillis();
        EIUSSSignerKey eiussSignerKey = eiuss.kGens(curveParams,10);
        end = System.currentTimeMillis();
        System.out.println("签名者keygen时间："+String.valueOf(end-begin)+"ms");
        begin = System.currentTimeMillis();
        EIUSSSanitizerKey eiussSanitizerKey = eiuss.kGenz(curveParams);
        end = System.currentTimeMillis();
        System.out.println("净化器keygen时间："+String.valueOf(end-begin)+"ms");
        String orgMsg="00,11,22,33,44,55,66,77,88,99";
        String[] re = orgMsg.split(",");
        List<byte[]> m = new ArrayList<byte[]>();
        for(int i=0;i<re.length;i++){
            m.add(re[i].getBytes());
        }
        List<Integer> am = new ArrayList<Integer>(Arrays.asList(0,1,2));
        //签名者
        begin = System.currentTimeMillis();
        Map<String, Long> detailTime = new HashMap<>();
        EIUSSSignature1 eiussSignature1 = eiuss.sign(curveParams,pp,eiussSignerKey,eiussSanitizerKey,m,am,detailTime);
        end = System.currentTimeMillis();
        System.out.println("签名时间："+String.valueOf(end-begin)+"ms");
        begin = System.currentTimeMillis();


        Boolean re1 = eiuss.verify(curveParams,pp,eiussSignerKey,eiussSanitizerKey,eiussSignature1,m,detailTime);
        end = System.currentTimeMillis();
        System.out.println("签名验证时间："+String.valueOf(end-begin)+"ms");
        begin = System.currentTimeMillis();
        EVeRSignature pi = eiuss.prove(curveParams,pp,eiussSignerKey,eiussSanitizerKey,eiussSignature1,m);
        end = System.currentTimeMillis();
        System.out.println("证明生成时间："+String.valueOf(end-begin)+"ms");
        begin = System.currentTimeMillis();
        int re2 = eiuss.judge(curveParams,pp,eiussSignerKey,eiussSanitizerKey,eiussSignature1,m,pi);
        end = System.currentTimeMillis();
        System.out.println("判断时间："+String.valueOf(end-begin)+"ms");
        //净化器
        List<Integer> dm = new ArrayList<>(Arrays.asList(0,1));//允许修改的消息的下标
        List<byte[]> msan = m;
        msan.set(0,"01".getBytes());
        msan.set(1,"10".getBytes());
        begin = System.currentTimeMillis();
        EIUSSSignature1 eiussSignatureSan1 =  eiuss.san(curveParams,pp,eiussSignerKey,eiussSanitizerKey,eiussSignature1,msan,dm,detailTime);
        end = System.currentTimeMillis();
        System.out.println("净化时间："+String.valueOf(end-begin)+"ms");
        Boolean re3 = eiuss.verify(curveParams,pp,eiussSignerKey,eiussSanitizerKey,eiussSignatureSan1,msan,detailTime);
        EVeRSignature pi1 = eiuss.prove(curveParams,pp,eiussSignerKey,eiussSanitizerKey,eiussSignatureSan1,msan);
        eiuss.judge(curveParams,pp,eiussSignerKey,eiussSanitizerKey,eiussSignatureSan1,msan,pi1);
    }
}

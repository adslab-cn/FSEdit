package test.mytest;

import java.io.ByteArrayInputStream;

import basic.PairingUtils;
import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Pairing;
import it.unisa.dia.gas.jpbc.PairingParameters;
import it.unisa.dia.gas.plaf.jpbc.pairing.PairingFactory;
import it.unisa.dia.gas.plaf.jpbc.pairing.parameters.PropertiesParameters;

public class Benchmark {
//    public static void main(String[] args)
    public void test(){
//        Pairing pairing = PairingFactory.getPairing("params/MNT224.properties");
        Pairing pairing = getPairParameterFromString();
        double[] time = new double[6];

        Element g = pairing.getG1().newRandomElement().getImmutable();
        Element h = pairing.getG2().newRandomElement().getImmutable();
        Element t = pairing.getZr().newRandomElement().getImmutable();
        Element egh = pairing.pairing(g,h).getImmutable();
        for(int i=0;i<100;i++){
            long begin = System.currentTimeMillis();
            Element e0 = g.powZn(t).getImmutable();
            long end = System.currentTimeMillis();
            time[0] += (end-begin);
            System.out.println("e0:"+(end-begin));

            begin = System.currentTimeMillis();
            Element e1 = h.powZn(t).getImmutable();
            end = System.currentTimeMillis();
            time[1] += (end-begin);
            System.out.println("e1:"+(end-begin));

            begin = System.currentTimeMillis();
            Element et = egh.powZn(t).getImmutable();
            end = System.currentTimeMillis();
            time[2] += (end-begin);
            System.out.println("et:"+(end-begin));

            begin = System.currentTimeMillis();
            Element ep = pairing.pairing(g,h).getImmutable();
            end = System.currentTimeMillis();
            time[3] += (end-begin);
            System.out.println("ep:"+(end-begin));

            begin = System.currentTimeMillis();
            byte[] bytei = String.valueOf(i).getBytes();
            Element eh1 = PairingUtils.MapByteArrayToGroup(pairing, bytei, PairingUtils.PairingGroupType.G2);
            end = System.currentTimeMillis();
            time[4] += (end-begin);
            System.out.println("eh1:"+(end-begin));

            begin = System.currentTimeMillis();
//            Element eh2 = pairing.pairing(g,h).getImmutable();
            Element eh2 = pairing.getG2().newElement().setFromHash(bytei,0,bytei.length).getImmutable();
            end = System.currentTimeMillis();
            time[5] += (end-begin);
            System.out.println("eh2:"+(end-begin));
        }
        System.out.println("===================================================================");
        for(int i=0;i<6;i++){
            System.out.println(time[i] / 100);
        }
    }
    public static Pairing  getPairParameterFromString(){
        String a_160_512 = "type a\n" +
                "q 3856034913306680000217606724750735662912687672804229045374747775213545228043890507183648492663308126233219157444913675997329577143701196605771413995166031\n" +
                "r 730750818665452757176057050065048642452048576511\n" +
                "h 5276812307030781457713568664562178237732212082987544111527448643542572626899942293648054525153555648308912\n" +
                "exp1 110\n" +
                "exp2 159\n" +
                "sign0 -1\n" +
                "sign1 1\n";
        String d_param = "type d\n" +
                "q 15028799613985034465755506450771565229282832217860390155996483840017\n" +
                "n 15028799613985034465755506450771561352583254744125520639296541195021\n" +
                "h 1\n" +
                "r 15028799613985034465755506450771561352583254744125520639296541195021\n" +
                "a 1871224163624666631860092489128939059944978347142292177323825642096\n" +
                "b 9795501723343380547144152006776653149306466138012730640114125605701\n" +
                "k 6\n" +
                "nk 11522474695025217370062603013790980334538096429455689114222024912184432319228393204650383661781864806076247259556378350541669994344878430136202714945761488385890619925553457668158504202786580559970945936657636855346713598888067516214634859330554634505767198415857150479345944721710356274047707536156296215573412763735135600953865419000398920292535215757291539307525639675204597938919504807427238735811520\n" +
                "hk 51014915936684265604900487195256160848193571244274648855332475661658304506316301006112887177277345010864012988127829655449256424871024500368597989462373813062189274150916552689262852603254011248502356041206544262755481779137398040376281542938513970473990787064615734720\n" +
                "coeff0 11975189258259697166257037825227536931446707944682470951111859446192\n" +
                "coeff1 13433042200347934827742738095249546804006687562088254057411901362771\n" +
                "coeff2 8327464521117791238079105175448122006759863625508043495770887411614\n" +
                "nqr 142721363302176037340346936780070353538541593770301992936740616924";
        PairingParameters params = new PropertiesParameters().load(new ByteArrayInputStream(d_param.getBytes()));
        Pairing pairing = PairingFactory.getPairing(params);
        return pairing;
    }
}

package fceds.tabs.DLIN;

import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Pairing;
import it.unisa.dia.gas.jpbc.PairingParameters;
import it.unisa.dia.gas.plaf.jpbc.pairing.PairingFactory;

import java.util.ArrayList;
import java.util.List;
import java.util.stream.Collectors;

public class GS_DLIN_Pairing {
    Pairing pairing;
    //for test
    PairingTupleElement lhs;
    PairingTupleElement rhs;
    TupleElement iotaA;

    public CRS setUP(Pairing pairing){
        this.pairing = pairing;
        CRS crs = new CRS(pairing);
        return crs;
    }

    public StatementAndWitness generateStatementAndWitness_PPE(Pairing pairing, CRS crs, int num){
        int aLength = (int) Math.ceil(Math.random() * 10);
//        int aLength = 3;//for test

        Element[] yElements = new Element[aLength];
        for (int i = 0; i < aLength; i++) {
            yElements[i] = pairing.getG1().newRandomElement().getImmutable();
        }
        final Vector y = new Vector(yElements);

        final List<Statement> statements_PPE = new ArrayList<>();
        for (int i = 0; i < num; i++) {
            statements_PPE.add( createStatement_PPE(pairing, aLength, 0, null, y) );
        }
        final Witness witness = new Witness(null, y);
        StatementAndWitness statementAndWitness = new StatementAndWitness(statements_PPE,witness);
        return statementAndWitness;
    }
    public StatementAndWitness generateStatementAndWitness_QE(Pairing pairing, CRS crs, int num){
//        int bLength = (int) Math.ceil(Math.random() * 10);
        int bLength = 1;//for test
        Element[] xElements = new Element[bLength];

        for (int i = 0; i < bLength; i++) {
            xElements[i] = pairing.getZr().newRandomElement().getImmutable();
        }
        final Vector x = new Vector(xElements);

        final List<Statement> statements_QE = new ArrayList<>();
        for (int i = 0; i < num; i++) {
            statements_QE.add( createStatement_QE(pairing, 0, bLength, x, null) );
        }
        final Witness witness = new Witness(x, null);
        StatementAndWitness statementAndWitness = new StatementAndWitness(statements_QE,witness);
        return statementAndWitness;
    }
    public Statement createStatement_QE(Pairing pairing, int aLength, int bLength, Vector x, Vector y){
        Element[] bElements = new Element[bLength];
        for (int i = 0; i < bLength; i++) {
            bElements[i] = pairing.getZr().newRandomElement().getImmutable();
        }
        Matrix gamma = Matrix.random(pairing.getZr(), bLength, bLength);
//        final Matrix gamma = null;//for test
        Vector b = new Vector(bElements);
        Element t = b.mul_subGD( x, pairing );
        if (gamma != null) {
            Vector tmp = gamma.multiply(x);
            t = t.add( x.mul_subGD(tmp, pairing) ).getImmutable();
        }
        //=========for test=========
        if(t.isEqual( bElements[0].mulZn(x.get(0)))) {//for test
            System.out.println("OK  t");
        }else{
            System.out.println("NO  t");
        }

//        if(t.isEqual(pairing.pairing(aElements[0],y.get(0)).add( pairing.pairing(y.get(0),y.get(0).mulZn(gamma.get(0,0)))  ))){
//           System.out.println("OK  -1");
//        }else{
//            System.out.println("NO  -0");
//        }
        Statement statement = new Statement(null,b,gamma,t);
        return  statement;
    }

    public Statement createStatement_PPE(Pairing pairing, int aLength, int bLength, Vector x, Vector y){
        Element[] aElements = new Element[aLength];
//        Element[] bElements = new Element[bLength];
        for (int i = 0; i < aLength; i++) {
            aElements[i] = pairing.getG1().newRandomElement().getImmutable();
        }
//        for (int i = 0; i < bLength; i++) {
//            bElements[i] = pairing.getG2().newRandomElement().getImmutable();
//        }
//        final Matrix gamma = Matrix.random(pairing.getZr(), aLength, aLength);
        final Matrix gamma = null;//for test
        final Vector a = new Vector(aElements);
//        final Vector b = new Vector(bElements);

        Element t = a.pair( y, pairing );
        if (gamma != null) {
            Vector tmp = gamma.multiply(y);
            t = t.add( y.pair(tmp, pairing) ).getImmutable();
        }
        //=========for test=========
//        if(t.isEqual( pairing.pairing(aElements[0],y.get(0))) ){//for test
//            System.out.println("OK  -1");
//        }else{
//            System.out.println("NO  -0");
//        }

//        if(t.isEqual(pairing.pairing(aElements[0],y.get(0)).add( pairing.pairing(y.get(0),y.get(0).mulZn(gamma.get(0,0)))  ))){
//           System.out.println("OK  -1");
//        }else{
//            System.out.println("NO  -0");
//        }
        Statement statement = new Statement(a,null,gamma,t);
        return  statement;
    }

    public Proof generateProof_PPE(CRS crs,List<Statement> statements,Witness witness){
//        final Matrix R = Matrix.random(crs.pairing.getZr(), witness.getX().getLength(), 2);
        final Matrix S = Matrix.random(crs.pairing.getZr(), witness.getY().getLength(), 3);
//        final NewVector c = R != null ? crs.iota(1, witness.getX() ).add( R.multiply(crs.getV()) ) : null;//2组CustomQuadraticElement元素(,)相乘得一个
        final NewVector d = S != null ? crs.iota(1, witness.getY()).add( S.mulZn(crs.getU()) ) : null;
        final ArrayList<SingleProof> proofs = statements.stream().map(statement -> getSingleProof_PPE(crs,statement, witness, null, S))
                .collect(Collectors.toCollection(ArrayList::new));
        return new Proof( null,d, proofs);
    }
    public Proof generateProof_QE(CRS crs,List<Statement> statements,Witness witness){
        final Matrix R = Matrix.random(crs.pairing.getZr(), witness.getX().getLength(), 2);
        final NewVector c = R != null ? crs.iota_MME( witness.getX() ).add( R.mulZn(crs.getV()) ) : null;//2组CustomQuadraticElement元素(,)相乘得一个
        //for test
        Element r1 = R.get(0,0);
        Element r2 = R.get(0,1);
        NewVector vector = crs.getU();
        TupleElement res =vector.get(0).mulZn(r1).add(vector.get(1).mulZn(r2) ).add( crs.getU_().mulZn(witness.getX().get(0)));
        if(res.equals(c.get(0))){
            System.out.println("OK  C");
        }else{
            System.out.println("NO  C");
        }

        final ArrayList<SingleProof> proofs = statements.stream().map(statement -> getSingleProof_QE(crs,statement, witness, R,null))
                .collect(Collectors.toCollection(ArrayList::new));
        return new Proof( c,null, proofs);
    }

    private SingleProof getSingleProof_PPE(CRS crs,final Statement statement, final Witness witness, final Matrix R, final Matrix S) {
        NewVector theta;
        if (S != null) {
            theta = S.getTranspose().mulZn(crs.iota(1, statement.getA()));
            if (statement.getGamma() != null) {
                Matrix matrix = statement.getGamma().add( statement.getGamma().getTranspose() );
                theta = theta.add(
                        S.getTranspose().multiply( matrix ).mulZn(crs.iota(1, witness.getY())) )
                        .add( S.getTranspose().multiply( statement.getGamma() ).multiply(S).mulZn(crs.getU()));
            }
//            Element ri;
//            Element[][] rh = Matrix.zeroE(crs.pairing.getZr(),3,3);
//            Matrix rH = new Matrix(rh);
//            for(int i=0;i<3;i++){
//                ri = crs.pairing.getZr().newRandomElement().getImmutable();
//                Matrix riHi = crs.getH(i+1).multiply(ri);
//                rH = rH.add(riHi);
//            }
//            NewVector rr = rH.mulZn( crs.getU() );
//            PairingTupleElement tt= rr.pairInB(crs.getU(),crs.pairing);
//            Element RR = crs.pairing.getG2().newRandomElement().getImmutable();
//            theta = theta.add( rH.multiply(crs.getU()));
        } else {
            theta = new NewVector();
        }
        return new SingleProof(theta);
    }
    private SingleProof getSingleProof_QE(CRS crs,final Statement statement, final Witness witness, final Matrix R, final Matrix S) {
        NewVector theta;
        if (R != null) {
            theta = R.getTranspose().mulZn(crs.iota_MME( statement.getB()));
            if (statement.getGamma() != null) {
                Matrix matrix = statement.getGamma().add( statement.getGamma().getTranspose() );
                theta = theta.add(
                        R.getTranspose().multiply( matrix ).mulZn(crs.iota_MME( witness.getX())) )
                        .add( R.getTranspose().multiply( statement.getGamma() ).multiply(R).mulZn(crs.getV()));
            }
        } else {
            theta = new NewVector();
        }
        return new SingleProof(theta);
    }

    public Boolean verify_PPE(CRS crs,final List<Statement> statements, final Proof proof){
        if (proof.getProofs().size() != statements.size()) {
            return false;
        }

        for (int i = 0; i < proof.getProofs().size(); i++) {
            if (!verifyOneEquation_PPE(crs,proof, statements.get(i), proof.getProofs().get(i))) {
                System.out.println("===========  "+i+" verify no "+"=============");
                return false;
            }else {
                System.out.println("===========  "+i+" verify yes "+"=============");
            }
        }
        return true;
    }
    public Boolean verify_QE(CRS crs,final List<Statement> statements, final Proof proof){
        if (proof.getProofs().size() != statements.size()) {
            return false;
        }

        for (int i = 0; i < proof.getProofs().size(); i++) {
            if (!verifyOneEquation_QE(crs,proof, statements.get(i), proof.getProofs().get(i))) {
                System.out.println("===========  "+i+" verify no "+"=============");
                return false;
            }else {
                System.out.println("===========  "+i+" verify yes "+"=============");
            }
        }
        return true;
    }
    //for symmetric for pairing product
    private boolean verifyOneEquation_PPE(CRS crs, final Proof proof, final Statement statement, final SingleProof singleProof) {
        PairingTupleElement lhs;
        PairingTupleElement rhs;
        if(statement.getGamma() != null){//used for symmetric
            if (statement.getA().getLength() != 0) {
                NewVector tmp = crs.iota(1, statement.getA());
                iotaA = tmp.get(0);
                lhs = tmp.pairInB(proof.getD(),crs.pairing,true);//结果是一个PairingTupleElement元素
            } else {
                Element[][] tmpe = Matrix.zeroE(pairing.getGT(),3,3);
                lhs = new PairingTupleElement(pairing.getGT(),tmpe);
            }
            lhs = lhs.add( proof.getD().pairInB( statement.getGamma().mulZn(proof.getD()), crs.pairing,true ));//QuarticElement元素的加法，对应位置相加
            rhs = crs.iotaT(ProblemType.PAIRING_PRODUCT, statement.getT())
                    .add( crs.getU().pairInB( singleProof.getTheta(), crs.pairing,true ) );
        }else {//used for aysmmetric
            if (statement.getA().getLength() != 0) {
                NewVector tmp = crs.iota(1, statement.getA());
                iotaA = tmp.get(0);
                lhs = tmp.pairInB(proof.getD(),crs.pairing,false);//结果是一个PairingTupleElement元素
            } else {
                Element[][] tmpe = Matrix.zeroE(pairing.getGT(),3,3);
                lhs = new PairingTupleElement(pairing.getGT(),tmpe);
            }
            rhs = crs.iotaT(ProblemType.PAIRING_PRODUCT, statement.getT())
                    .add( singleProof.getTheta().pairInB( crs.getU(), crs.pairing ,false) );//for test
        }
//        if (statement.getA().getLength() != 0) {
//            NewVector tmp = crs.iota(2, statement.getA());
//            iotaA = tmp.get(0);
//            lhs = tmp.pairInB(proof.getD(),crs.pairing,true);//结果是一个PairingTupleElement元素
//        } else {
//            Element[][] tmpe = Matrix.zeroE(pairing.getGT(),3,3);
//            lhs = new PairingTupleElement(pairing.getGT(),tmpe);
//        }
//
//        if (statement.getGamma() != null) {//use symmetric map
//            lhs = lhs.add( proof.getD().pairInB( statement.getGamma().mulZn(proof.getD()), crs.pairing,true ));//QuarticElement元素的加法，对应位置相加
//            rhs = crs.iotaT(ProblemType.PAIRING_PRODUCT, statement.getT())
//                    .add( crs.getU().pairInB( singleProof.getTheta(), crs.pairing,true ) );
//        }else{//use asymmetric map
//            rhs = crs.iotaT(ProblemType.PAIRING_PRODUCT, statement.getT())
//                    .add( singleProof.getTheta().pairInB( crs.getU(), crs.pairing ,false) );//for test
//        }
//        PairingTupleElement rhs = crs.iotaT(ProblemType.PAIRING_PRODUCT, statement.getT())
//                .add( crs.getU().pairInB( singleProof.getTheta(), crs.pairing,true ) );

        return lhs.isEqual(rhs);
    }
    //for asymmetric for pairing product
    private boolean verifyOneEquation_asy(CRS crs, final Proof proof, final Statement statement, final SingleProof singleProof) {
        PairingTupleElement lhs;
        if (statement.getA().getLength() != 0) {
            NewVector tmp = crs.iota(1, statement.getA());
            iotaA = tmp.get(0);
            lhs = tmp.pairInB(proof.getD(),crs.pairing,false);//结果是一个PairingTupleElement元素
        } else {
            Element[][] tmpe = Matrix.zeroE(pairing.getGT(),3,3);
            lhs = new PairingTupleElement(pairing.getGT(),tmpe);
        }

        PairingTupleElement rhs = crs.iotaT(ProblemType.PAIRING_PRODUCT, statement.getT())
                .add( singleProof.getTheta().pairInB( crs.getU(), crs.pairing ,false) );//for test

        return lhs.isEqual(rhs);
    }
    private boolean verifyOneEquation_QE(CRS crs, final Proof proof, final Statement statement, final SingleProof singleProof) {
        PairingTupleElement lhs;
        PairingTupleElement rhs;
        if(statement.getGamma() != null){//used for symmetric
            if (statement.getB().getLength() != 0) {
                NewVector tmp = crs.iota_MME( statement.getB());
                iotaA = tmp.get(0);
                lhs = proof.getC().pairInB(tmp,crs.pairing,true);//结果是一个PairingTupleElement元素
            } else {
                Element[][] tmpe = Matrix.zeroE(pairing.getGT(),3,3);
                lhs = new PairingTupleElement(pairing.getGT(),tmpe);
            }
            lhs = lhs.add( proof.getC().pairInB( statement.getGamma().mulZn(proof.getC()), crs.pairing,true ));//QuarticElement元素的加法，对应位置相加

            rhs = crs.iotaT(ProblemType.QUADRATIC, statement.getT())
                    .add( crs.getV().pairInB( singleProof.getTheta(), crs.pairing,true ) );
        }else {//used for aysmmetric
            if (statement.getB().getLength() != 0) {
                NewVector tmp = crs.iota_MME( statement.getB());
                iotaA = tmp.get(0);
                lhs = tmp.pairInB(proof.getC(),crs.pairing,false);//结果是一个PairingTupleElement元素
            } else {
                Element[][] tmpe = Matrix.zeroE(pairing.getGT(),3,3);
                lhs = new PairingTupleElement(pairing.getGT(),tmpe);
            }

            rhs = crs.iotaT(ProblemType.QUADRATIC, statement.getT())
                    .add( crs.getV().pairInB(singleProof.getTheta() , crs.pairing ,false) );//for test
        }

//        if (statement.getA().getLength() != 0) {
//            NewVector tmp = crs.iota(2, statement.getA());
//            iotaA = tmp.get(0);
//            lhs = tmp.pairInB(proof.getD(),crs.pairing,true);//结果是一个PairingTupleElement元素
//        } else {
//            Element[][] tmpe = Matrix.zeroE(pairing.getGT(),3,3);
//            lhs = new PairingTupleElement(pairing.getGT(),tmpe);
//        }
//
//        if (statement.getGamma() != null) {//use symmetric map
//            lhs = lhs.add( proof.getD().pairInB( statement.getGamma().mulZn(proof.getD()), crs.pairing,true ));//QuarticElement元素的加法，对应位置相加
//            rhs = crs.iotaT(ProblemType.PAIRING_PRODUCT, statement.getT())
//                    .add( crs.getU().pairInB( singleProof.getTheta(), crs.pairing,true ) );
//        }else{//use asymmetric map
//            rhs = crs.iotaT(ProblemType.PAIRING_PRODUCT, statement.getT())
//                    .add( singleProof.getTheta().pairInB( crs.getU(), crs.pairing ,false) );//for test
//        }
//        PairingTupleElement rhs = crs.iotaT(ProblemType.PAIRING_PRODUCT, statement.getT())
//                .add( crs.getU().pairInB( singleProof.getTheta(), crs.pairing,true ) );

        return lhs.isEqual(rhs);
    }
    public static void main(String[] args){
        final PairingParameters pairingParameters =  PairParameterUtils.getPairParameterFromString("a_160_512");
        Pairing pairing = PairingFactory.getPairing(pairingParameters);
        //test PPE
        GS_DLIN_Pairing gs_nizk = new GS_DLIN_Pairing();
        CRS crs = gs_nizk.setUP(pairing);
        StatementAndWitness statementAndWitness = gs_nizk.generateStatementAndWitness_PPE(pairing,crs,1);
        List<Statement> statement = statementAndWitness.getStatement();
        Witness witness = statementAndWitness.getWitness();
        Proof proof = gs_nizk.generateProof_PPE(crs,statementAndWitness.getStatement(),statementAndWitness.getWitness());
        Boolean res = gs_nizk.verify_PPE(crs,statementAndWitness.getStatement(),proof);
        if(res){
            System.out.println("verify ok");
        }else {
            System.out.println("verify no");
        }


//        Element r0 = pairing.getZr().newZeroElement().getImmutable();
//        Element r1 = pairing.getZr().newOneElement().getImmutable();
//        Element r0 = pairing.getGT().newZeroElement().getImmutable();
//        Element r1 = pairing.getGT().newOneElement().getImmutable();
//        Field G1 = pairing.getG1();
//        Field G2 = pairing.getG2();
//        Field Gt = pairing.getGT();
//        Field Zr = pairing.getZr();
//        Element gg = pairing.getG1().newRandomElement().powZn(Zr.newRandomElement());
//        Field tt = gg.getField();
//        pairing.getG1().newOneElement().mul(pairing.getG1().newRandomElement());
//        Element t2 = gg.add(gg);
//        Field t22 = t2.getField();
        Element r = pairing.getZr().newRandomElement().getImmutable();
        Element g = pairing.getG1().newRandomElement().getImmutable();
        Element g2 = g.mulZn(pairing.getZr().newElement(1)).getImmutable();
        Element gr1 = g.powZn(r);
//        Element gr2 = g.mulZn(r);
//        if(gr1.isEqual(gr2)){
//            System.out.println("yes");//out
//        }else {
//            System.out.println("no");
//        }
//        Element g1 = pairing.getG1().newRandomElement().getImmutable();
//        Element g2 = pairing.getG2().newRandomElement().getImmutable();
//        Element g11 = g1.add(g2).getImmutable();
//        Element g12 = g1.mul(g2).getImmutable();
//        if(g11.isEqual(g12)){
//            System.out.println("yes");//out
//        }else {
//            System.out.println("no");
//        }
//        Element g1 = pairing.getG1().newOneElement().getImmutable();
//        Element g2 = pairing.getG2().newZeroElement().getImmutable();
//        Field G1 = pairing.getG1();
//        TupleElement t = new TupleElement(pairing,G1,G1.newRandomElement().getImmutable(),G1.newRandomElement().getImmutable(),G1.newRandomElement().getImmutable());
//        TupleElement t1 = new TupleElement(pairing,G1,G1.newRandomElement().getImmutable(),G1.newRandomElement().getImmutable(),G1.newRandomElement().getImmutable());
//        PairingTupleElement T1 = t.pair(t1,pairing);
//        PairingTupleElement T2 = t1.pair(t,pairing);
//        Boolean RES = T1.isEqual(T2);


//        ===============for test============
//        NewVector d = proof.getD();
//        Element s1 = proof.matrix.get(0,0);
//        Element s2 = proof.matrix.get(0,1);
//        Element s3 = proof.matrix.get(0,2);
//        NewVector u = crs.getU();
//        Element ad0 = u.get(0).X.mulZn(s1).add(u.get(2).X.mulZn(s3)).getImmutable();
//        Element ad1 = u.get(1).Y.mulZn(s2).add(u.get(2).Y.mulZn(s3)).getImmutable();
//        Element ad2 = u.get(0).Z.mulZn(s1).add( u.get(1).Z.mulZn(s2) ).add( u.get(2).Z.mulZn(s3) ).getImmutable();
//        ad2 = ad2.add(witness.getY().get(0)).getImmutable();
//        TupleElement adi = new TupleElement(pairing,pairing.getG2(),ad0,ad1,ad2);
//        if(adi.equals(d.get(0))){
//            System.out.println("OK  -1   compute d");
//        }else {
//            System.out.println("NO  -1   compute d");
//        }
//        NewVector theta = proof.getProofs().get(0).getTheta();
//        Element zero  =pairing.getG2().newZeroElement().getImmutable();
//        Element a = statement.get(0).getA().get(0).getImmutable();
//        TupleElement A = new TupleElement(pairing,pairing.getG2(),zero,zero,a);
//        TupleElement t1 = A.mulZn(s1);
//        TupleElement t2 =  A.mulZn(s2);
//        TupleElement t3 = A.mulZn(s3);
//        NewVector thetai = new NewVector(new TupleElement[]{t1,t2,t3});
//        if(theta.equals(thetai)){
//            System.out.println("OK  -2   compute theta");
//        }else {
//            System.out.println("NO  -2   compute theta");
//        }

//        Element f = pairing.getG2().newRandomElement().getImmutable();
//        Element f0 = pairing.getG2().newRandomElement().getImmutable();
//        Element F12 =pairing.getGT().newElement(2).getImmutable();
//        Element F121 =pairing.getZr().newElement(2).getImmutable();
//        Element f1 = pairing.pairing(f,pairing.getG1().newZeroElement().getImmutable()).getImmutable();
//        Element f12 = f1.div(F12);
//        Element p1 = pairing.pairing(f,f0).getImmutable();
//        Element p2 = pairing.pairing(f0,f).getImmutable();
//        Element re1 = p1.mulZn(F121.invert()).add(p2.mulZn(F121.invert())).getImmutable();
//        if(re1.mulZn(F121).isEqual(  p1.add(p2)     )){
//            System.out.println("OK  -3   compute test========");
//        }else {
//            System.out.println("NO  -3   compute test========");
//        }

        //for test AY
//        PairingTupleElement left = A.pair(d.get(0),pairing);
//        PairingTupleElement right = crs.iotaT(ProblemType.PAIRING_PRODUCT,statement.get(0).getT());
//        PairingTupleElement thetaiu = thetai.pairInB(u,pairing);

        //===============for test============
//        PairingTupleElement left = TupleElement.pair(A,d.get(0),pairing);
//        PairingTupleElement right = crs.iotaT(ProblemType.PAIRING_PRODUCT,statement.get(0).getT());
//        PairingTupleElement thetaiu = thetai.pairInB1(u,pairing);
//
//        if(left.E[2][1].isEqual(thetaiu.E[2][1])){
//            System.out.println("OK  -4   compute left");
//        }else {
//            System.out.println("NO  -4   compute left");
//        }
//        right = right.add( thetaiu);
//        if(left.isEqual(right)){
//            System.out.println("OK  -3   compute verify");
//        }else {
//            System.out.println("NO  -3   compute verify");
//        }

//        if(left.isEqual(gs_nizk.lhs)){
//            System.out.println("OK  -2   compute lhs");
//        }else {
//            System.out.println("NO  -2   compute lhs");
//        }
//        if(A.equals(gs_nizk.iotaA)){
//            System.out.println("OK  -2   compute lhs iotaA");
//        }else {
//            System.out.println("NO  -2   compute lhs iotaA");
//        }

//        left.add()


    }
}

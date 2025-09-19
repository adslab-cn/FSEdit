package fceds.tabs.DLIN;

import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Pairing;
import it.unisa.dia.gas.jpbc.PairingParameters;
import it.unisa.dia.gas.plaf.jpbc.pairing.PairingFactory;
import java.util.ArrayList;
import java.util.List;
import java.util.stream.Collectors;

import static fceds.tabs.DLIN.ProblemType.QUADRATIC;

public class GS_DLIN_Quadratic {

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
//        Matrix gamma = Matrix.random(pairing.getZr(), bLength, bLength);
        final Matrix gamma = null;//for test
        Vector b = new Vector(bElements);
        Element t = b.mul_subGD( x, pairing );
        if (gamma != null) {
            Vector tmp = gamma.multiply(x);
            t = t.add( x.mul_subGD(tmp, pairing) ).getImmutable();
        }
        //=========for test=========
//        if(t.isEqual( bElements[0].mulZn(x.get(0)))) {//for test
//            System.out.println("OK  t");
//        }else{
//            System.out.println("NO  t");
//        }
        Statement statement = new Statement(null,b,gamma,t);
        return  statement;
    }


    public Proof generateProof_QE(CRS crs,List<Statement> statements,Witness witness){
        final Matrix R = Matrix.random(crs.pairing.getZr(), witness.getX().getLength(), 2);
        final NewVector c = R != null ? crs.iota_MME( witness.getX() ).add( R.mulZn(crs.getV()) ) : null;//2组CustomQuadraticElement元素(,)相乘得一个
        //for test
//        Element r1 = R.get(0,0);
//        Element r2 = R.get(0,1);
//        NewVector vector = crs.getU();
//        TupleElement res =vector.get(0).mulZn(r1).add(vector.get(1).mulZn(r2) ).add( crs.getU_().mulZn(witness.getX().get(0)));
//        if(res.equals(c.get(0))){
//            System.out.println("OK  C");
//        }else{
//            System.out.println("NO  C");
//        }

        final ArrayList<SingleProof> proofs = statements.stream().map(statement -> getSingleProof_QE(crs,statement, witness, R,null))
                .collect(Collectors.toCollection(ArrayList::new));
        return new Proof( c,null, proofs);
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

            rhs = crs.iotaT(QUADRATIC, statement.getT())
                    .add( crs.getV().pairInB( singleProof.getTheta(), crs.pairing,true ) );
        }else {//used for aysmmetric
            if (statement.getB().getLength() != 0) {
                NewVector tmp = crs.iota_MME( statement.getB());
                iotaA = tmp.get(0);
                lhs = proof.getC().pairInB(tmp,crs.pairing,false);//结果是一个PairingTupleElement元素
            } else {
                Element[][] tmpe = Matrix.zeroE(pairing.getGT(),3,3);
                lhs = new PairingTupleElement(pairing.getGT(),tmpe);
            }

            rhs = crs.iotaT(QUADRATIC, statement.getT())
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
        //test QE
        GS_DLIN_Quadratic gs_nizk = new GS_DLIN_Quadratic();
        CRS crs = gs_nizk.setUP(pairing);
        StatementAndWitness statementAndWitness = gs_nizk.generateStatementAndWitness_QE(pairing,crs,1);
        List<Statement> statement = statementAndWitness.getStatement();
        Witness witness = statementAndWitness.getWitness();
        Proof proof = gs_nizk.generateProof_QE(crs,statementAndWitness.getStatement(),statementAndWitness.getWitness());
        Boolean res = gs_nizk.verify_QE(crs,statementAndWitness.getStatement(),proof);
        if(res){
            System.out.println("verify ok");
        }else {
            System.out.println("verify no");
        }
    }
}
